use crate::{
    capture::{Capture, CaptureType, ICaptureEvent},
    client::ClientManager,
    clipboard::{Clipboard, ClipboardEvent, ClipboardInbox},
    config::{Config, ConfigError},
    connect::{ClipboardSender, DialRefusal, LanMouseConnection},
    crypto,
    discovery::{Discovery, DiscoveryEvent},
    dns::{DnsEvent, DnsResolver},
    emulation::{Emulation, EmulationEvent},
    enter_hook,
    hop_log::Lifecycle,
    listen::{ClipboardSenderListen, LanMouseListener, ListenerCreationError},
    permission_watch::{AfterGrant, Change, Permission, PermissionWatch, Side},
    prompt_gate::{Admit, PromptGate},
};
use futures::StreamExt;
use hops_ipc::{
    AsyncFrontendListener, AttemptOrigin, CaptureState, ClientHandle, DaemonEndpoint,
    DiscoveredDevice, EmulationState, FrontendEvent, FrontendRequest, IpcError,
    IpcListenerCreationError, Position,
};
use local_channel::mpsc::{Receiver, channel};
use log;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock},
    time::Instant,
};
use thiserror::Error;
use tokio::{process::Command, sync::Notify};

mod pending;

#[derive(Debug, Error)]
pub enum ServiceError {
    #[error(transparent)]
    IpcListen(#[from] IpcListenerCreationError),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    ListenError(#[from] ListenerCreationError),
    #[error("failed to load certificate: `{0}`")]
    Certificate(#[from] crypto::Error),
    #[error("connection setup failed: {0}")]
    Connect(String),
    #[error(transparent)]
    Trust(#[from] crate::trust_file::TrustFileError),
    #[error(transparent)]
    TrustStore(#[from] crate::trust::TrustError),
    #[error(transparent)]
    Authority(#[from] crate::authority::AuthorityError),
    #[error("could not listen for stop requests: {0}")]
    Signal(io::Error),
    /// A macOS permission was granted while the daemon ran, and launchd
    /// starts it again after an unsuccessful exit, which this is (#221).
    #[error("macOS now grants hops {0}; exiting so that launchd starts it again with the grant")]
    PermissionGranted(String),
}

/// What asks the daemon to stop and leave through its shutdown, which lets go
/// of held keys and buttons.
///
/// Ctrl+C alone missed every service manager: launchd, systemd and
/// `hops-ctl stop-daemon` send SIGTERM, so the process died with its injected
/// input still held on this machine (#197). A console window closing or the
/// system shutting down is Windows' equivalent. A forced kill still skips
/// the shutdown, on every platform.
///
/// Every stream is made once, before the service loop. A listener made per
/// loop iteration misses a request that lands between two iterations, and
/// once tokio has installed its handler the default action no longer ends the
/// process either, so that request would be lost.
struct StopRequests {
    #[cfg(unix)]
    int: tokio::signal::unix::Signal,
    #[cfg(unix)]
    term: tokio::signal::unix::Signal,
    #[cfg(windows)]
    ctrl_c: tokio::signal::windows::CtrlC,
    #[cfg(windows)]
    close: tokio::signal::windows::CtrlClose,
    #[cfg(windows)]
    shutdown: tokio::signal::windows::CtrlShutdown,
}

impl StopRequests {
    #[cfg(unix)]
    const DESCRIPTION: &'static str = "Ctrl+C or SIGTERM";
    #[cfg(windows)]
    const DESCRIPTION: &'static str = "Ctrl+C, the console closing, or system shutdown";

    #[cfg(unix)]
    fn new() -> io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            int: signal(SignalKind::interrupt())?,
            term: signal(SignalKind::terminate())?,
        })
    }

    #[cfg(windows)]
    fn new() -> io::Result<Self> {
        use tokio::signal::windows;
        Ok(Self {
            ctrl_c: windows::ctrl_c()?,
            close: windows::ctrl_close()?,
            shutdown: windows::ctrl_shutdown()?,
        })
    }

    /// The next stop request, named for the log. Cancel-safe: every branch
    /// is a `recv` on a stream that keeps a request it has not yet returned.
    #[cfg(unix)]
    async fn next(&mut self) -> &'static str {
        tokio::select! {
            _ = self.int.recv() => "Ctrl+C (SIGINT)",
            _ = self.term.recv() => "SIGTERM",
        }
    }

    #[cfg(windows)]
    async fn next(&mut self) -> &'static str {
        tokio::select! {
            _ = self.ctrl_c.recv() => "Ctrl+C",
            _ = self.close.recv() => "console close",
            _ = self.shutdown.recv() => "system shutdown",
        }
    }
}

/// How a refused answer to a pairing's number begins. Not as a refused
/// grant: `hops cli authorize-key` reads any notice that begins that way as
/// its own grant refused.
const PAIRING_NOT_FINISHED: &str = "The pairing is not finished";

/// How often a device being added is dialled again until it answers (#195).
const ADD_DIAL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// How often the links this machine dials to be driven are matched to what
/// its devices and leases say (#15): a new pairing, a device switched on or
/// re-addressed, or a lease withdrawn, is acted on within this long.
const DIAL_BACK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// How often the daemon looks for leases that have lapsed while nothing was
/// being sent.
///
/// A minute, not a second: the point-of-injection check already refuses a
/// lapsed lease the instant a peer sends anything, so this only has to catch
/// the quiet case — a session held open with no traffic — and advance the
/// persisted clock floor. Sweeping harder would cost a sealed write per tick
/// and buy nothing the hot path does not already cover.
const LEASE_SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

pub struct Service {
    /// configuration
    config: Config,
    /// input capture
    capture: Capture,
    /// input emulation
    emulation: Emulation,
    /// dns resolver
    resolver: DnsResolver,
    /// LAN discovery: advertise this machine and browse for others. `None` when
    /// switched off in config or when mDNS could not start — discovery is a
    /// convenience, never a precondition for hops running (#136).
    discovery: Option<Discovery>,
    /// Discovery has heard no other machine since it started, for long
    /// enough to say so (#149).
    discovery_quiet: bool,
    /// Peers seen on the network, bounded. Not trusted: a claimed
    /// fingerprint here is an unauthenticated assertion by whatever is on the
    /// LAN, useful only for labelling and for spotting a mismatch when the TLS
    /// certificate actually arrives.
    discovered: crate::discovery::DiscoveredPeers,
    /// frontend listener
    frontend_listener: AsyncFrontendListener,
    /// The lease store. Shared with both TLS verifiers, which ask it the
    /// question for their own direction — see [`crate::transport::Trust`].
    ///
    /// Replaces a flat `HashMap<fingerprint, label>` plus a separate revoked
    /// table. Expulsion lives in the store now rather than beside it, because
    /// with one set there is no second table to outrank the first: a hand-edit
    /// is caught by the seal over the file, not by a precedence rule.
    trust: crate::transport::Trust,
    /// Sealed persistence for the store above, and whether a change is still
    /// waiting to reach it.
    trust_saver: crate::trust_save::TrustSaver,
    /// The devices the `[authorized_fingerprints]` cache has listed, so one
    /// removed from it is known to have been removed there.
    cache_listed: crate::cache_listed::Listed,
    /// What every app that attaches is told about devices forgotten at start
    /// because the cache no longer listed them. Not only the first: the front
    /// door's build probe attaches too, before the app it opens, and hangs up.
    forgotten_at_start: Option<String>,
    /// When to read config.toml again to confirm what the last reload found
    /// removed from the cache ([`crate::cache_listed::SETTLE`]).
    removal_check: Option<tokio::time::Instant>,
    /// Raised as the config is reloaded and as a removal check ends.
    #[cfg(test)]
    config_signals: std::sync::Arc<ConfigSignals>,
    /// The pairing prompts raised and not yet answered.
    pending_attempts: pending::PendingAttempts,
    /// Whether a pairing prompt may appear right now (#195).
    prompt_gate: crate::prompt_gate::PromptGate,
    /// How far a test has moved the clock the pairing window is timed by, so
    /// it can let a window close without waiting for it.
    #[cfg(test)]
    pairing_skew: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// Devices switched on while the pairing window was open and not yet
    /// paired, dialled every second until they connect, with when that began.
    /// Without it a new device is only dialled when the pointer crosses to it.
    adding: HashMap<ClientHandle, Instant>,
    /// Pairings approved here and not yet confirmed on both machines, with
    /// when, where from, and whether that machine knocked here. One that has
    /// no number on screen once the pairing window has passed is forgotten,
    /// so it cannot summon a number card later (#195).
    approved: HashMap<String, Approved>,
    /// Pairings whose number is on screen here, until both machines confirm
    /// or the attempt ends (#11, #167).
    ceremonies: HashMap<String, Ceremony>,
    /// The attempts the listener holds, for machines adding this one.
    pairings_in: crate::pairing::Pairings,
    pairing_events_in: Option<Receiver<crate::pairing::PairingEvent>>,
    /// The attempts the connection holds, for machines this one adds.
    pairings_out: crate::pairing::Pairings,
    pairing_events_out: Option<Receiver<crate::pairing::PairingEvent>>,
    /// (outgoing) client information
    client_manager: ClientManager,
    /// current port
    port: u16,
    /// the public key fingerprint for (D)TLS
    public_key_fingerprint: String,
    /// notify for pending frontend events
    frontend_event_pending: Notify,
    /// frontend events queued for sending
    pending_frontend_events: VecDeque<FrontendEvent>,
    /// status of input capture (enabled / disabled)
    capture_status: CaptureState,
    /// Whether input emulation runs, and why not when it should.
    emulation_status: EmulationState,
    /// The backend emulation runs that discards every event, while it runs
    /// one (#238). Told to every frontend that attaches.
    emulation_discards: Option<String>,
    /// Watches for a macOS permission granted while capture or emulation
    /// cannot start (#221).
    permission_watch: PermissionWatch,
    /// Whether this process may create an event tap, which only the user's
    /// enable request opens (#243). The watch and the backends ask through
    /// it; a test's daemon has one of its own.
    tap_gate: &'static input_event::accessibility::Gate,
    /// The switched-on devices whose edge is settled: where capture holds
    /// one for each, or `None` for a device whose pairing lets it control
    /// this machine, and not this machine control it (#259). See
    /// [`Service::settle_edges`].
    edges: HashMap<ClientHandle, Option<Position>>,
    /// Which machine each device is, as capture asks before a crossing.
    machines: crate::connect::Machines,
    /// How many times every edge was settled, for a test to count.
    #[cfg(test)]
    edge_settles: std::rc::Rc<std::cell::Cell<usize>>,
    /// keep track of registered connections to avoid duplicate barriers
    incoming_conns: HashSet<SocketAddr>,
    /// addrs whose cursor is currently ON this device (crossing-level state) —
    /// used only to log entered/left exactly once per crossing, distinct from
    /// `incoming_conns` which is connection-level
    currently_controlling: HashSet<SocketAddr>,
    /// map from capture handle to connection info
    incoming_conn_info: HashMap<ClientHandle, Incoming>,
    /// peers with a live INCOMING connection (addr -> fingerprint), tracked at the
    /// connection level (independent of whether their cursor has crossed in) and
    /// re-emitted on Sync so a freshly-attached UI sees who is connected right now
    connected_peers: HashMap<SocketAddr, String>,
    next_trigger_handle: u64,
    /// cross-machine clipboard sync backend (local monitor + apply)
    clipboard: Clipboard,
    /// whether the clipboard backend is still running (false once it stops, so
    /// the run loop does not busy-poll a closed channel)
    clipboard_alive: bool,
    /// The power assertion that keeps this machine awake while a paired
    /// device may control it; settled after every event.
    keep_awake: crate::keep_awake::KeepAwake,
    /// inbound clipboard text received from peers, applied to the local
    /// clipboard if the pairing still takes it from its sender
    clipboard_in: ClipboardInbox,
    /// Dials that ended in a way the user may need telling about (from the
    /// connect side). An untrusted receiver becomes a `ConnectionAttempt` so
    /// the UI can offer to authorize it — the outbound counterpart of the
    /// inbound pairing prompt. A refusal becomes a notice (#171).
    dial_refusals: Receiver<DialRefusal>,
    /// When each device last had a refusal notice of each kind, so a device
    /// refused on every crossing, or every second while it is being added,
    /// says so once a minute rather than each time.
    refusal_notices: RecentNotices,
    /// a client's peer_fingerprint was just learned — persist it and republish
    persist_requests: Receiver<ClientHandle>,
    /// a client's LIVE state changed — republish it, without touching the config
    ///
    /// Separate from `persist_requests` because this fires often and writes
    /// nothing: a peer coming up, going away, or announcing its capabilities is
    /// not a configuration change. Nothing republished a client after its first
    /// publication, so a sender kept showing what was true when the link was
    /// made — including "not accepting input" about a peer that had recovered.
    state_changes: Receiver<ClientHandle>,
    /// broadcast local clipboard changes to outgoing-connection peers
    clipboard_out_conn: ClipboardSender,
    /// force-close outgoing sessions to a receiver whose trust was revoked
    revoke_conn: crate::connect::OutboundRevoker,
    /// force-close incoming sessions from a sender whose trust was revoked
    revoke_listen: crate::listen::ConnRevoker,
    /// broadcast local clipboard changes to incoming-connection peers
    clipboard_out_listen: ClipboardSenderListen,
    /// Whether this machine listens for peers; `false` when it only dials
    /// out (#15).
    listening: bool,
    /// The links this machine dials to the machines that control it (#15).
    dial_back: crate::dial_back::DialBack,
    /// Links machines dialled to be driven by this one, from the listener.
    dialled_in: Option<Receiver<crate::listen::DialledIn>>,
    /// Takes such a link as its device's link.
    adopter: crate::connect::Adopter,
}

#[derive(Debug)]
struct Incoming {
    fingerprint: String,
    addr: SocketAddr,
    pos: Position,
}

/// A number on screen here, waiting for the person and the other machine.
#[derive(Debug, Clone)]
struct Ceremony {
    role: crate::pairing::Role,
    /// The attempt the number was compared in.
    attempt: u64,
    /// The number this machine arrived at.
    number: String,
    /// What a machine being added offers: the number among two others.
    choices: Vec<String>,
    addr: SocketAddr,
    /// The person here answered rightly.
    answered: bool,
    /// The answer on this machine's card and the one the other machine sent,
    /// when no way of control agrees with both (#220).
    disagree: Option<(crate::pairing::Answer, crate::pairing::Answer)>,
}

impl Ceremony {
    fn check(&self) -> hops_ipc::PairingCheck {
        match self.role {
            crate::pairing::Role::Show => hops_ipc::PairingCheck::Show(self.number.clone()),
            crate::pairing::Role::Pick => hops_ipc::PairingCheck::Pick(self.choices.clone()),
        }
    }
}

/// The next item from `rx`, or never, once it is gone or closed.
async fn next_or_never<T>(rx: &mut Option<Receiver<T>>) -> T {
    if let Some(r) = rx.as_mut() {
        if let Some(item) = r.recv().await {
            return item;
        }
    }
    *rx = None;
    std::future::pending().await
}

/// When each device last had a refusal notice of each kind.
///
/// A crossing into a device that refuses this machine is retried on every
/// crossing, and a device being added is dialled every second, so without
/// this the same notice would repeat as fast as the dials do.
#[derive(Default)]
struct RecentNotices {
    shown: HashMap<(ClientHandle, &'static str), Instant>,
}

impl RecentNotices {
    /// How long a notice stays quiet after it is shown.
    const QUIET: std::time::Duration = std::time::Duration::from_secs(60);

    /// Whether a notice of `kind` about `handle` may be shown at `now`, and
    /// if so, record that it was.
    fn due(&mut self, handle: ClientHandle, kind: &'static str, now: Instant) -> bool {
        // Handles are never reused, so a removed device's entries would stay.
        if self.shown.len() >= 64 {
            self.shown
                .retain(|_, at| now.saturating_duration_since(*at) < Self::QUIET);
        }
        match self.shown.get(&(handle, kind)) {
            Some(at) if now.saturating_duration_since(*at) < Self::QUIET => false,
            _ => {
                self.shown.insert((handle, kind), now);
                true
            }
        }
    }

    /// Let the next notice of `kind` about `handle` be shown at once: what
    /// it would be about has changed.
    fn forget(&mut self, handle: ClientHandle, kind: &'static str) {
        self.shown.remove(&(handle, kind));
    }
}

/// The notice that a device's hostname resolves to nothing. The lookup made
/// as a device is switched on or renamed and the ones a dial-out makes after
/// each dial share it, so the person is told once, not once by each.
const NOT_RESOLVED: &str = "not-resolved";

/// Drop any persisted client pin naming a fingerprint the trust store has no
/// record of.
///
/// Such a pin can never let anyone in — the outbound dial is fail-closed against
/// it — but it CAN silently brick a client: no machine can satisfy it, so every
/// dial fails identity verification with no visible cause. Dropping it lets the
/// client re-learn the identity on its next successful handshake, which is
/// exactly what a never-connected client does. A pin the trust store knows is
/// kept through any edit to the device's hostname or address (#99).
///
/// So is a pin to a machine listed to pair again (#231): it was measured, when
/// that machine proved its key at the device's address, and it is what folds
/// the device's card and the listing into one. It grants nothing, as the
/// listing grants nothing.
fn drop_untrusted_pins(
    client_manager: &ClientManager,
    trust: &crate::trust::TrustStore,
) -> Vec<ClientHandle> {
    let stale: Vec<(ClientHandle, String)> = client_manager
        .get_client_states()
        .into_iter()
        .filter_map(|(h, _, s)| {
            s.peer_fingerprint
                // `is_known`, not `has_live_lease`: a lapsed lease must keep
                // its pin, or a device that only needed renewing is stranded on
                // an address we forgot.
                .filter(|fp| !trust.is_known(fp) && trust.to_pair_again(fp).is_none())
                .map(|fp| (h, fp))
        })
        .collect();
    for (h, fp) in &stale {
        log::warn!(
            "client {h}: dropping pinned fingerprint {fp} — the trust store has \
             no record of it, so the dial could only ever fail"
        );
        client_manager.clear_pins_matching(fp);
    }
    stale.into_iter().map(|(h, _)| h).collect()
}

/// Whether device `handle` may be pinned to `fp`, a machine that proved its
/// key at `addr` when the device was dialled (#231): `fp` is still listed to
/// pair again, the device is still pinned to no machine, and it still dials
/// `addr`. A device whose address changed while the dial ran is not the
/// device that address answered for.
fn may_pin_to_listed(
    clients: &ClientManager,
    trust: &crate::trust::TrustStore,
    handle: ClientHandle,
    fp: &str,
    addr: SocketAddr,
) -> bool {
    trust.to_pair_again(fp).is_some()
        && clients.peer_fingerprint(handle).is_none()
        && clients.targets(handle, addr)
}

/// Why an approved prompt granted nothing.
#[derive(Debug, Error, PartialEq, Eq)]
pub(crate) enum GrantRefused {
    #[error("no pending connection attempt, so there is no observed provenance to shape the grant")]
    NoAttempt,
    #[error(transparent)]
    Store(#[from] crate::trust::TrustError),
}

/// The grant an approved prompt makes: what the person approving answered
/// on its card (#220, #182).
///
/// Which way control goes is asked, and never inferred from how the other
/// machine arrived: a knock here and a dial from here can each be approved
/// in any direction, and the lease drives in exactly the one chosen, recorded
/// as the origin the store checks. The clipboard is shared, the way control
/// goes, only on a yes.
///
/// An attempt is still required. A grant with no prompt behind it is the case
/// worth failing closed on.
///
/// Through [`crate::trust::TrustStore::issue_answered`], which takes no term,
/// so the grant does not lapse (#183). Out of `Service::add_authorized_key`
/// so a test can run the grant itself without standing up a daemon.
pub(crate) fn grant_for_attempt(
    trust: &mut crate::trust::TrustStore,
    fingerprint: &str,
    label: &str,
    origin: Option<AttemptOrigin>,
    controller: hops_ipc::Controller,
    clipboard: bool,
) -> Result<crate::trust::Caps, GrantRefused> {
    if origin.is_none() {
        return Err(GrantRefused::NoAttempt);
    }
    trust.issue_answered(fingerprint, label, controller, clipboard)?;
    Ok(trust
        .lease(fingerprint)
        .map_or(crate::trust::Caps::NONE, |l| l.caps))
}

/// Where a device being added stands, for [`adding_verdict`].
#[derive(Debug, Clone, Copy)]
struct Adding {
    /// Still a device, and switched on.
    on: bool,
    /// Its link is up.
    linked: bool,
    /// Since it was switched on from the add form.
    waited: std::time::Duration,
    /// This machine's pairing window is open.
    window_open: bool,
    /// This machine approved the machine that answered, which has not
    /// approved this one back (#167).
    approved_here: bool,
}

/// An approval here waiting for its pairing to finish.
#[derive(Debug, Clone, Copy)]
struct Approved {
    at: Instant,
    /// Where the attempt approved came from.
    addr: Option<SocketAddr>,
    /// That machine knocked here, rather than this machine dialling it.
    knocked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddVerdict {
    /// Dial it again.
    Dial,
    /// Keep it being added, undialled: its link is up, and may yet be
    /// refused by a machine that has not approved this one (#171).
    Wait,
    /// Stop without a word: it was switched off or removed, or its link was
    /// up when the time ran out.
    Done,
    /// Stop, and say why.
    GaveUp(GaveUp),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GaveUp {
    /// Nothing answered, or neither machine approved.
    NotPaired,
    /// This machine approved; the other never did.
    NotApprovedThere,
}

impl GaveUp {
    fn notice(self, name: &str) -> String {
        match self {
            GaveUp::NotPaired => format!(
                "Pairing with {name} did not finish in two minutes. Open add device on \
                 both machines, then switch {name} off and on to try again."
            ),
            GaveUp::NotApprovedThere => format!(
                "Pairing with {name} did not finish in two minutes: this machine approved \
                 it, and {name} never approved this one. Open add device on {name}, then \
                 switch {name} off and on here to try again."
            ),
        }
    }
}

/// Whether to go on dialling a device being added (#195), and whether to say
/// why when stopping. The dial goes on while it is on and unlinked, for the
/// pairing window, and waits while it is linked; an approval here that the
/// other machine never answers still ends in a notice, which says which
/// machine did not approve.
fn adding_verdict(a: Adding) -> AddVerdict {
    if !a.on {
        return AddVerdict::Done;
    }
    if !a.window_open || a.waited >= PromptGate::WINDOW {
        if a.linked {
            return AddVerdict::Done;
        }
        return AddVerdict::GaveUp(if a.approved_here {
            GaveUp::NotApprovedThere
        } else {
            GaveUp::NotPaired
        });
    }
    if a.linked {
        return AddVerdict::Wait;
    }
    AddVerdict::Dial
}

/// What the person is told when a pairing ends on its own. `answered_adding`
/// is this machine adding the other, its person having confirmed: only then
/// can the other machine have paired alone, its answer lost on the way.
/// What the person is told when `name` runs a hops that offers only
/// classical key exchange (#18).
pub(crate) fn without_hybrid_notice(name: &str) -> String {
    format!(
        "{name} runs a hops older than v0.13.1, which this version will not connect \
         to: links now use post-quantum key exchange, so a recording of one cannot be \
         read later. Update hops on {name}."
    )
}

pub(crate) fn ended_notice(name: &str, why: &crate::pairing::Why, answered_adding: bool) -> String {
    use crate::pairing::Why;
    let stranded = if answered_adding {
        format!(" If {name} lists this machine as paired, remove it there, then add it again.")
    } else {
        " Add the device again on both machines to retry.".to_string()
    };
    match why {
        Why::NoComparison => format!(
            "{name} offered no number to compare, so pairing did not start and nothing \
             was trusted. It runs a version of hops from before pairing numbers, or it \
             already trusts this machine: update hops there, or remove this machine there, \
             then add the device again."
        ),
        Why::Closed => format!(
            "Pairing with {name} ended before both machines confirmed, so nothing was \
             trusted here.{stranded}"
        ),
        Why::TimedOut => format!(
            "Pairing with {name} was not confirmed on both machines within two minutes, \
             so nothing was trusted here.{stranded}"
        ),
        Why::DeviceGone => format!(
            "Pairing with {name} ended: the device was removed or switched off here, so \
             nothing was trusted."
        ),
        Why::Unexpected => format!(
            "Pairing with {name} ended: it sent something other than its confirmation, so \
             nothing was trusted."
        ),
        Why::Failed(e) => {
            format!("Pairing with {name} failed ({e}), so nothing was trusted.{stranded}")
        }
    }
}

/// What the person is told when the two cards were answered so that neither
/// machine can control the other: `ours`, the answer here, and `theirs`, the
/// one `name` sent.
pub(crate) fn disagreement_notice(
    name: &str,
    ours: crate::pairing::Answer,
    theirs: crate::pairing::Answer,
) -> String {
    let way = |this_controls: bool, that_controls: bool| match (this_controls, that_controls) {
        (true, true) => "each controls the other".to_string(),
        (true, false) => format!("this machine controls {name}"),
        _ => format!("{name} controls this machine"),
    };
    format!(
        "Pairing with {name} ended, so nothing was trusted: the answer here was that {}, \
         and the answer on {name} was that {}, so neither machine could control the \
         other. Add the device again, and choose the same machine to be in control on \
         both.",
        way(ours.controls(), ours.controlled()),
        way(theirs.controlled(), theirs.controls()),
    )
}

/// The notice while emulation runs `name`, a backend that discards every
/// event. It runs only when the configuration or `HOPS_ALLOW_DUMMY` asks for
/// it, so it names that rather than a permission.
pub(crate) fn discarding_notice(name: &str) -> String {
    format!(
        "{}: it runs the \"{name}\" backend, which discards everything a peer \
         sends. hops runs it only when the configuration or HOPS_ALLOW_DUMMY asks \
         for it.",
        hops_ipc::CANNOT_INJECT
    )
}

/// A device as a notice names it: its label, or the start of its fingerprint
/// when it has none.
fn named(label: &str, fp: &str) -> String {
    let label = label.trim();
    if label.is_empty() {
        format!("the device {}", fp.get(..11).unwrap_or(fp))
    } else {
        format!("\"{label}\"")
    }
}

/// Hold the claim before the config is read, and read it only then.
///
/// `claim` is a future, so nothing of it runs until it is awaited here.
async fn claim_then_read_config<L, C>(
    claim: impl std::future::Future<Output = Result<L, IpcListenerCreationError>>,
    load_config: impl FnOnce() -> Result<C, ConfigError>,
) -> Result<(L, C), ServiceError> {
    let claimed = claim.await?;
    let config = load_config()?;
    Ok((claimed, config))
}

/// What a removal from the `[authorized_fingerprints]` table in config.toml
/// takes away, by fingerprint, with the name each is held under: each device
/// the store writes to that table, and each machine a build before the store
/// listed there, held to be paired again (#231). The table only ever takes
/// one of these away; it grants nothing, to either.
fn removable_from_the_file(store: &crate::trust::TrustStore) -> HashMap<String, String> {
    let mut removable = store.config_cache();
    for (fp, listed) in store.every_to_pair_again() {
        removable
            .entry(fp.to_string())
            .or_insert_with(|| listed.label.clone());
    }
    removable
}

/// How a notice names `fp`: by its pairing's name, or the name it is listed
/// under to be paired again (#231).
fn name_held(store: &crate::trust::TrustStore, fp: &str) -> String {
    let label = store
        .label(fp)
        .or_else(|| store.to_pair_again(fp).map(|p| p.label.clone()))
        .unwrap_or_default();
    named(&label, fp)
}

/// `fp` as a notice of its removal from config.toml tells it: by its name,
/// and whether it held only a listing to be paired again (#231).
fn forgotten_as(store: &crate::trust::TrustStore, fp: &str) -> crate::cache_listed::Forgotten {
    crate::cache_listed::Forgotten {
        name: name_held(store, fp),
        to_pair_again: store.to_pair_again(fp).is_some(),
    }
}

/// Forget each device the trust store holds that the `[authorized_fingerprints]`
/// cache in `config` listed before and no longer lists: an older build, or a
/// person, removed it there (see `crate::cache_listed`). A machine listed to
/// be paired again (#231) is forgotten the same way. A removal found is
/// confirmed by reading the file again once it has settled. Returns the
/// store, what the cache has listed, the devices forgotten, and
/// whether the two reads disagreed, when the first read is not to be recorded
/// in place of what was.
async fn forget_removed_from_cache(
    mut store: crate::trust::TrustStore,
    config: &Config,
    config_dir: &std::path::Path,
) -> (
    crate::trust::TrustStore,
    crate::cache_listed::Listed,
    Vec<crate::cache_listed::Forgotten>,
    bool,
) {
    let listed = crate::cache_listed::Listed::read(config_dir);
    let mut removed = listed.removed(
        &removable_from_the_file(&store),
        config.listed_as_trusted().as_ref(),
    );
    let mut disagreed = false;
    if !removed.is_empty() {
        // Only when something reads as removed, so a start pays nothing.
        tokio::time::sleep(crate::cache_listed::SETTLE).await;
        let found = removed.len();
        removed = crate::cache_listed::confirmed(removed, config.listed_on_disk().as_ref());
        disagreed = removed.len() != found;
    }
    let mut forgotten = Vec::new();
    for fp in removed {
        let told = forgotten_as(&store, &fp);
        store.forget(&fp);
        log::warn!(
            "forgot {} ({fp}): config.toml no longer lists it, so it was removed there, \
             by hand or by an older build",
            told.name
        );
        forgotten.push(told);
    }
    (store, listed, forgotten, disagreed)
}

/// Record, of what the `[authorized_fingerprints]` cache in `config` lists,
/// the devices `store` trusts or lists to be paired again: removing one of
/// them from the file later is a removal. While `keep`, what was recorded is
/// kept as well.
fn record_listed(
    listed: &mut crate::cache_listed::Listed,
    store: &crate::trust::TrustStore,
    config: &Config,
    keep: bool,
) {
    let granted: std::collections::HashSet<String> = removable_from_the_file(store)
        .keys()
        .map(|fp| crate::cache_listed::canonical(fp))
        .collect();
    let now: Vec<String> = config
        .listed_as_trusted()
        .unwrap_or_default()
        .keys()
        .map(|fp| crate::cache_listed::canonical(fp))
        .filter(|fp| granted.contains(fp))
        .collect();
    if let Err(e) = listed.record_keeping(now, keep) {
        log::warn!("could not record which devices config.toml lists: {e}");
    }
}

impl Service {
    /// Start the daemon on `endpoint`: claim it, then read the config, then
    /// everything else.
    ///
    /// The claim is the single-instance check. A daemon started beside a
    /// running one, or racing another through startup, stops at it with
    /// `AlreadyRunning`, having opened only its own log and the claim's lock
    /// file. It never reads or writes the config, the identity key or the
    /// trust store that the running daemon holds, nor on unix the token. On
    /// Windows the token names the pipe, so `endpoint` was worked out from it
    /// before this is called.
    pub async fn start(
        endpoint: &DaemonEndpoint,
        load_config: impl FnOnce() -> Result<Config, ConfigError>,
    ) -> Result<Self, ServiceError> {
        let (frontend_listener, config) =
            claim_then_read_config(AsyncFrontendListener::at(endpoint), load_config).await?;
        log::info!("using config: {:?}", config.config_path());
        log::info!("Press {:?} to release the mouse", config.release_bind());
        Self::new(config, frontend_listener).await
    }

    /// Everything after the claim and the config. Private, so no daemon is
    /// built without a claimed endpoint.
    async fn new(
        config: Config,
        frontend_listener: AsyncFrontendListener,
    ) -> Result<Self, ServiceError> {
        let capture_backend = config.capture_backend().map(|b| b.into());
        let emulation_backend = config.emulation_backend().map(|b| b.into());
        Self::with_backends(
            config,
            frontend_listener,
            capture_backend,
            emulation_backend,
        )
        .await
    }

    /// [`Self::new`] with the capture and emulation backends chosen by the
    /// caller, which a config file cannot name for every backend.
    async fn with_backends(
        config: Config,
        frontend_listener: AsyncFrontendListener,
        capture_backend: Option<input_capture::Backend>,
        emulation_backend: Option<input_emulation::Backend>,
    ) -> Result<Self, ServiceError> {
        Self::with_backends_among(
            config,
            frontend_listener,
            capture_backend,
            emulation_backend,
            input_emulation::InputEmulation::auto_order(),
        )
        .await
    }

    /// [`Self::with_backends`], trying `emulation_candidates` in order when
    /// no emulation backend is chosen.
    async fn with_backends_among(
        config: Config,
        frontend_listener: AsyncFrontendListener,
        capture_backend: Option<input_capture::Backend>,
        emulation_backend: Option<input_emulation::Backend>,
        emulation_candidates: Vec<input_emulation::Backend>,
    ) -> Result<Self, ServiceError> {
        let client_manager = ClientManager::default();
        for client in config.clients() {
            client_manager.add_with_config(client);
        }
        // The identity has to come before the lease store: the store is keyed
        // to THIS machine's fingerprint, and a store issued to another machine
        // is refused at the door rather than silently adopted.
        let identity = crypto::load_or_generate_key_and_cert(config.cert_path())?;
        let identity = Arc::new(identity);
        let public_key_fingerprint = crypto::certificate_fingerprint(&identity);

        // Load the sealed store, migrating off [authorized_fingerprints] /
        // [revoked_fingerprints] on first run. After this those tables are a
        // CACHE the daemon writes and never reads as authority — which is what
        // closes the config-reload door: a config change stops being a trust
        // change.
        let config_dir = config
            .cert_path()
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .to_path_buf();
        let authority: Arc<dyn crate::authority::Authority> =
            Arc::new(crate::authority::SoftwareAuthority::load_or_generate(
                &config_dir.join(crate::authority::AUTHORITY_KEY_FILE_NAME),
            )?);
        let (mut trust_file, loaded) = crate::trust_file::TrustFile::open(&config_dir, authority)?;

        let store = match loaded {
            // A version 1 store moves to version 2 here, and a pairing never
            // confirmed is dropped, each saved before anything else happens.
            crate::trust_file::Loaded::Present { leases, .. } => {
                crate::trust_file::start(&mut trust_file, &public_key_fingerprint, &leases)?
            }
            crate::trust_file::Loaded::Absent => {
                // First run under leases. This is the one-way door: after it,
                // the config tables never answer a trust question again.
                //
                // Through the store, deliberately, and granting nothing: the
                // old list never said which machine controls which, so each
                // machine it names is listed to be paired again, and the
                // pairing card asks the direction (#231, #220).
                let mut store =
                    crate::trust::TrustStore::new(&public_key_fingerprint, trust_file.now())?;
                let report = store.migrate_from_config(
                    &config.authorized_fingerprints(),
                    &config.revoked_fingerprints(),
                    trust_file.now(),
                );
                log::info!(
                    "migrated the trust store: {} to pair again, {} removed before, {} dropped",
                    report.to_pair_again.len(),
                    report.refused.len(),
                    report.dropped.len(),
                );
                trust_file.save(&crate::trust_file::records_of(&store))?;
                store
            }
        };

        let (store, mut cache_listed, forgotten, disagreed) =
            forget_removed_from_cache(store, &config, &config_dir).await;
        let mut trust_saver = crate::trust_save::TrustSaver::new(trust_file);
        if !forgotten.is_empty() {
            // Through the saver, so a save that fails is retried every minute
            // and every app that attaches is told, as for any trust change.
            let names: Vec<&str> = forgotten.iter().map(|f| f.name.as_str()).collect();
            let unsaved = trust_saver.save_change(&store, format!("removing {}", names.join(", ")));
            if let Some(unsaved) = unsaved {
                log::error!("{unsaved}");
            }
        }
        // A device forgotten but not yet off disk stays recorded, or the next
        // start would trust it again from the store on disk. So does one the
        // first read lacked and the second did not: that read was of a save
        // part done, and a removal of the device later must still read as one.
        // A file with no table at all lists nothing and removes nothing, so
        // it leaves the record as it was.
        let keep = trust_saver.is_pending() || disagreed || config.listed_as_trusted().is_none();
        record_listed(&mut cache_listed, &store, &config, keep);
        let forgotten_at_start =
            (!forgotten.is_empty()).then(|| crate::cache_listed::notice(&forgotten));
        drop_untrusted_pins(&client_manager, &store);
        let trust: crate::transport::Trust = Arc::new(RwLock::new(store));

        // clipboard sync: a single inbound channel both transports push received
        // payloads into, each with its sender's fingerprint, plus the local
        // monitor/apply backend. Only a peer whose lease carries clipboard-from
        // reaches the channel, and each link holds a bounded share of it
        // (transport::QUEUED_PER_LINK). The bound is per link, not per peer:
        // a peer linked more than once holds a share on each. The backend
        // reads the clipboard only
        // while some pairing, switched on, takes it.
        let (clipboard_in_tx, clipboard_in) = channel();
        let (refusals_tx, dial_refusals) = channel();
        let (persist_tx, persist_requests) = channel();
        let (state_tx, state_changes) = channel();
        let clipboard = Clipboard::new(trust.clone(), client_manager.clone());

        // listener + connection. Both hold the same store and ask it different
        // questions: the listener whether a peer may drive us, the connection
        // whether we may drive a peer.
        // A machine that only dials out binds no port (#15): the links it
        // dials to be driven are read by a listener that listens on none.
        let listening = config.listen();
        let mut listener = if listening {
            LanMouseListener::new(
                config.port(),
                identity.clone(),
                trust.clone(),
                clipboard_in_tx.clone(),
            )
            .await?
        } else {
            LanMouseListener::dial_only(identity.clone(), trust.clone(), clipboard_in_tx.clone())
                .await?
        };
        let dial_back = crate::dial_back::DialBack::new(
            identity.clone(),
            trust.clone(),
            client_manager.clone(),
            listener.admitter(),
            refusals_tx.clone(),
            state_tx.clone(),
        );
        let dialled_in = listener.take_dialled_in();
        let mut conn = LanMouseConnection::new(
            identity.clone(),
            client_manager.clone(),
            trust.clone(),
            clipboard_in_tx,
            refusals_tx,
            persist_tx,
            state_tx,
        )
        .map_err(|e| ServiceError::Connect(e.to_string()))?;
        let adopter = conn.adopter();

        // clipboard broadcast handles — grabbed before the transports are moved
        // into capture/emulation below.
        let clipboard_out_conn = conn.clipboard_sender();
        let clipboard_out_listen = listener.clipboard_sender(client_manager.clone());
        // revocation handles, grabbed before both are moved into capture/emulation
        let revoke_conn = conn.revoker();
        let machines = conn.machines();
        let revoke_listen = listener.revoker();
        // and the attempts each holds for a machine mid-pairing (#167)
        let pairings_in = listener.pairings();
        let pairing_events_in = listener.take_pairing_events();
        // One board for both, so a machine dialled while it dials holds one
        // attempt, not two (#220).
        conn.share_pairings(pairings_in.clone());
        let pairings_out = conn.pairings();
        let pairing_events_out = conn.take_pairing_events();

        // input capture + emulation
        let capture = Capture::new(capture_backend, conn, config.release_bind());
        let emulation = Emulation::among(
            emulation_backend,
            emulation_candidates,
            listener,
            trust.clone(),
        );

        // create dns resolver
        let resolver = DnsResolver::new()?;

        // announce this machine on the LAN and look for others
        let instance = hostname::get()
            .ok()
            .and_then(|h| h.into_string().ok())
            .unwrap_or_else(|| "hops".to_string());
        // Nothing to announce on a machine that listens on no port.
        let discovery = Discovery::new(
            config.discovery() && listening,
            config.port(),
            &public_key_fingerprint,
            &instance,
        );

        let port = config.port();
        let clipboard_in = ClipboardInbox::new(clipboard_in, trust.clone(), client_manager.clone());
        // The process's own gate, which the macOS backends ask through too.
        // A test's daemon gets one of its own, so that one test's enable
        // request opens nothing for another.
        #[cfg(not(test))]
        let tap_gate = &input_event::accessibility::GATE;
        #[cfg(test)]
        let tap_gate: &'static input_event::accessibility::Gate =
            Box::leak(Box::new(input_event::accessibility::Gate::new()));
        let service = Self {
            config,
            capture,
            emulation,
            frontend_listener,
            resolver,
            discovery,
            discovery_quiet: false,
            discovered: Default::default(),
            trust,
            trust_saver,
            cache_listed,
            removal_check: None,
            #[cfg(test)]
            config_signals: Default::default(),
            forgotten_at_start,
            pending_attempts: Default::default(),
            prompt_gate: crate::prompt_gate::PromptGate::new(),
            #[cfg(test)]
            pairing_skew: Default::default(),
            adding: HashMap::new(),
            approved: HashMap::new(),
            ceremonies: HashMap::new(),
            pairings_in,
            pairing_events_in,
            pairings_out,
            pairing_events_out,
            public_key_fingerprint,
            client_manager,
            frontend_event_pending: Default::default(),
            port,
            pending_frontend_events: Default::default(),
            capture_status: Default::default(),
            emulation_status: Default::default(),
            emulation_discards: None,
            permission_watch: PermissionWatch::of_this_machine(tap_gate),
            tap_gate,
            edges: Default::default(),
            machines,
            #[cfg(test)]
            edge_settles: Default::default(),
            incoming_conn_info: Default::default(),
            incoming_conns: Default::default(),
            currently_controlling: Default::default(),
            connected_peers: Default::default(),
            next_trigger_handle: 0,
            clipboard,
            clipboard_alive: true,
            keep_awake: crate::keep_awake::KeepAwake::for_this_machine(),
            clipboard_in,
            dial_refusals,
            refusal_notices: RecentNotices::default(),
            persist_requests,
            state_changes,
            clipboard_out_conn,
            clipboard_out_listen,
            revoke_conn,
            revoke_listen,
            listening,
            dial_back,
            dialled_in,
            adopter,
        };
        Ok(service)
    }

    pub async fn run(&mut self) -> Result<(), ServiceError> {
        let active = self.client_manager.active_clients();
        for handle in active.iter() {
            // small hack: `activate_client()` checks, if the client
            // is already active in client_manager and does not create a
            // capture barrier in that case so we have to deactivate it first
            self.client_manager.deactivate_client(*handle);
            self.edges.remove(handle);
        }

        for handle in active {
            self.activate_client(handle);
        }
        self.settle_edges().await;

        // A lease nothing checks is a data structure. The point-of-injection
        // check catches a lapse the moment a peer sends anything, because it
        // rides the attacker's own code path and cannot be starved; this sweep
        // catches the quiet case — a peer holding a session open and sending
        // nothing — and is the only thing that advances the persisted clock
        // floor while the daemon runs.
        let mut lease_sweep = tokio::time::interval(LEASE_SWEEP_INTERVAL);
        lease_sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut add_dials = tokio::time::interval(ADD_DIAL_INTERVAL);
        add_dials.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut dial_back = tokio::time::interval(DIAL_BACK_INTERVAL);
        dial_back.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // Before the loop and once: a stream made per iteration would miss a
        // signal that lands between two of them, and once tokio installs its
        // handler the default action (exit) no longer applies.
        let mut stop = StopRequests::new().map_err(ServiceError::Signal)?;
        log::info!("service running; stops on {}", StopRequests::DESCRIPTION);
        let mut restart_for = None;

        self.settle_keep_awake();
        loop {
            // Edges are settled after each event but those two that fire on
            // every move at an edge, and change nothing an edge follows.
            let mut settle = true;
            tokio::select! {
                _ = lease_sweep.tick() => {
                    self.sweep_lapsed_leases();
                    // A power assertion the system refused is tried again at
                    // this pace, not after every event.
                    self.settle_keep_awake();
                    self.keep_awake.retry_refused();
                }
                _ = dial_back.tick() => self.dial_back.reconcile(),
                dialled = next_or_never(&mut self.dialled_in) => self.handle_dialled_in(dialled),
                _ = add_dials.tick(), if !self.adding.is_empty() || !self.approved.is_empty() => {
                    self.retry_adding();
                    self.forget_unstarted_pairings();
                }
                event = next_or_never(&mut self.pairing_events_in) => self.handle_pairing_event(event),
                event = next_or_never(&mut self.pairing_events_out) => self.handle_pairing_event(event),
                request = self.frontend_listener.next() => self.handle_frontend_request(request),
                _ = self.frontend_event_pending.notified() => self.handle_frontend_pending().await,
                event = self.emulation.event() => {
                    settle = !matches!(event, EmulationEvent::EdgePushed { .. });
                    self.handle_emulation_event(event)
                }
                event = self.capture.event() => {
                    settle = !matches!(event, ICaptureEvent::CaptureBegin(_));
                    self.handle_capture_event(event)
                }
                event = self.resolver.event() => self.handle_resolver_event(event),
                event = async {
                    match self.discovery.as_mut() {
                        Some(d) => d.event().await,
                        // discovery off: never resolve, so this arm never wins
                        None => std::future::pending().await,
                    }
                } => self.handle_discovery_event(event),
                event = self.clipboard.changed(), if self.clipboard_alive => self.handle_clipboard_change(event).await,
                handle = self.persist_requests.recv() => {
                    if let Some(handle) = handle {
                        log::debug!("client {handle}: persisting newly-learned peer fingerprint");
                        // persist so the device join survives a restart, and
                        // republish so the merged card appears immediately
                        self.save_config();
                        self.broadcast_client(handle);
                    }
                }
                handle = self.state_changes.recv() => {
                    if let Some(handle) = handle {
                        // Republish only. No save_config: a peer being up or
                        // down is not configuration, and writing the file on
                        // every transition would put disk churn on the ping path.
                        self.broadcast_client(handle);
                    }
                }
                refusal = self.dial_refusals.recv() => {
                    if let Some(refusal) = refusal {
                        self.handle_dial_refusal(refusal);
                    }
                }
                text = self.clipboard_in.next() => {
                    if let Some(text) = text {
                        self.clipboard.apply(text);
                    }
                }
                _ = self.config.changed() => self.handle_config_change(),
                _ = tokio::time::sleep_until(
                    self.removal_check.unwrap_or_else(tokio::time::Instant::now)
                ), if self.removal_check.is_some() => self.check_removals(),
                change = self.permission_watch.changed() => match change {
                    Change::Granted(after) => {
                        if let Some(granted) = self.after_permission_granted(after) {
                            restart_for = Some(granted);
                            break;
                        }
                    }
                    Change::Revoked { side, missing } => {
                        self.after_permission_revoked(side, &missing)
                    }
                },
                why = stop.next() => {
                    log::info!("{why} received");
                    break;
                }
            }
            // After every event rather than where trust changes: those are
            // many places, and one missed would keep the machine awake, or
            // let it sleep, until the next.
            self.settle_keep_awake();
            // The same for each device's edge, which follows its pairing and
            // its machine, both changed in many places (#259).
            if settle {
                self.settle_edges().await;
            }
        }

        log::info!("terminating service ...");
        self.keep_awake.release_for_exit();
        self.dial_back.stop_all();
        log::debug!("terminating capture ...");
        self.capture.terminate().await;
        log::debug!("terminating emulation ...");
        self.emulation.terminate().await;
        if let Some(d) = self.discovery.as_mut() {
            log::debug!("withdrawing the network announcement ...");
            d.terminate().await;
        }
        log::debug!("terminating dns resolver ...");
        self.resolver.terminate().await;

        match restart_for {
            Some(granted) => Err(ServiceError::PermissionGranted(granted)),
            None => Ok(()),
        }
    }

    /// Hold the power assertion while some paired device may control this
    /// machine, and only then.
    fn settle_keep_awake(&mut self) {
        let wanted = crate::keep_awake::wanted(&self.trust);
        self.keep_awake.set(wanted);
    }

    /// A macOS permission capture or emulation was missing is now granted
    /// (#221). Returns what was granted when the daemon should exit so that
    /// launchd starts it again with the grant; otherwise tells the user it
    /// takes effect once hops restarts.
    fn after_permission_granted(&mut self, after: AfterGrant) -> Option<String> {
        let granted = after.granted();
        match after {
            AfterGrant::Exit(_) => Some(granted),
            AfterGrant::Tell(_) => {
                log::warn!(
                    "macOS now grants hops {granted}; trying again with it. launchd did \
                     not start this daemon, so it cannot restart itself: a side whose \
                     check still reads the old answer starts once the service restarts"
                );
                // As "enable input" does. Emulation's check, and capture's
                // for Accessibility, see the grant in this process; Input
                // Monitoring's may not until it restarts.
                if !self.capture_status.is_enabled() {
                    self.capture.reenable();
                }
                if !self.emulation_status.is_enabled() {
                    self.emulation.reenable();
                }
                self.notify_frontend(FrontendEvent::Error(format!(
                    "macOS now grants hops {granted}. hops is trying again with it; if \
                     a banner remains, it clears once the hops service restarts: stop \
                     it and start it again."
                )));
                None
            }
        }
    }

    /// macOS took a permission from a side that runs (#240). Emulation
    /// stops, so that it reports the permission to grant rather than keep a
    /// backend whose events macOS drops without a word. Capture stops on its
    /// own, from its backend's check, and is never reported here.
    fn after_permission_revoked(&mut self, side: Side, missing: &[Permission]) {
        log::warn!(
            "macOS no longer grants hops {}; {side} stops until it is granted again",
            crate::permission_watch::named(missing)
        );
        if side == Side::Emulation {
            // Posting events is granted with Accessibility: the one
            // permission emulation names.
            let mut named = Vec::new();
            for permission in missing {
                let p = match permission {
                    Permission::Accessibility | Permission::PostEvents => {
                        input_emulation::Permission::Accessibility
                    }
                    Permission::InputMonitoring => continue,
                };
                if !named.contains(&p) {
                    named.push(p);
                }
            }
            self.emulation.stop_for_missing(named);
        }
    }

    /// A *local* clipboard change → broadcast it to every connected peer the
    /// pairing shares it with, on links in either direction. `None` means the
    /// clipboard backend stopped; disable the arm.
    ///
    /// Content *applied from a peer* is intentionally NOT re-broadcast (apply()
    /// seeds the poll baseline, so it never fires `changed()`), which prevents
    /// A→B→A echo. The consequence: clipboard sync is PAIRWISE — in a 3+-machine
    /// star, a copy on one peer reaches this hub but is not forwarded to the
    /// others. Multi-hop would need origin-tagging + versioned de-dup; out of
    /// scope for the current 1-sender/1-receiver model.
    async fn handle_clipboard_change(&mut self, event: Option<ClipboardEvent>) {
        match event {
            Some(ClipboardEvent::Changed(text)) => {
                self.clipboard_out_conn.broadcast(text.clone()).await;
                self.clipboard_out_listen.broadcast(text).await;
            }
            None => {
                log::warn!("clipboard sync stopped");
                self.clipboard_alive = false;
            }
        }
    }

    fn handle_frontend_request(&mut self, request: Option<Result<FrontendRequest, IpcError>>) {
        let request = match request.expect("frontend listener closed") {
            Ok(r) => r,
            Err(e) => return log::error!("error receiving request: {e}"),
        };
        match request {
            FrontendRequest::Activate(handle, active) => {
                self.set_client_active(handle, active);
                if active {
                    self.begin_adding(handle);
                } else {
                    self.adding.remove(&handle);
                }
                self.save_config();
            }
            FrontendRequest::AuthorizeKey {
                label,
                fingerprint,
                controller,
                clipboard,
            } => {
                if self.refuse_while_remotely_driven(hops_ipc::GRANT_REFUSED, "grant trust") {
                    return;
                }
                self.add_authorized_key(label, fingerprint, controller, clipboard);
                self.save_config();
            }
            FrontendRequest::ChangePort(port) => self.change_port(port),
            FrontendRequest::Create(device) => self.add_device(device),
            FrontendRequest::Delete {
                handle,
                fingerprint,
            } => {
                // Only the device the frontend showed. Handles are never
                // reused, but the device behind one can learn or lose its pin
                // between the frontend drawing it and the user confirming, and
                // the pin is what gets revoked below.
                if !self.still_as_shown(handle, fingerprint.as_deref(), "deleted") {
                    return;
                }
                // Deleting a device REVOKES it. hops can read every keystroke on
                // the machine, so "remove this device" has to mean removed —
                // previously delete forgot the dial address but left the peer's
                // key authorized, so a machine the user believed they had removed
                // could still take their keyboard and mouse.
                //
                // Deliberately here and NOT in remove_client(): that is also
                // called by handle_config_change, which removes clients it
                // replaces, so revoking there would drop trust on a reload.
                //
                // A config saved before #12 can hold a second device pinned
                // to the same machine, folded into this one's card. It goes
                // too: left behind, the revocation clears its pin and it
                // dials whatever answers at its address.
                let mut gone = vec![handle];
                if let Some(fp) = self.client_manager.peer_fingerprint(handle) {
                    gone.extend(
                        self.client_manager
                            .every_pinned_to(&fp)
                            .into_iter()
                            .filter(|&h| h != handle),
                    );
                    // A device folded into a listing to pair again (#231) is
                    // one card with it, and deleting the card removes both.
                    let recorded = {
                        let trust = self.trust.read().expect("lock");
                        trust.is_known(&fp) || trust.to_pair_again(&fp).is_some()
                    };
                    if recorded {
                        log::warn!("deleting client {handle}: also revoking its trust ({fp})");
                        self.remove_authorized_key(fp);
                    }
                }
                for handle in gone {
                    self.remove_client(handle);
                }
                self.save_config();
            }
            // Sent only when the user clicks enable input or open settings,
            // or runs the matching command: never by a frontend on its own.
            FrontendRequest::EnableCapture => {
                self.tap_gate.consent();
                self.capture.reenable();
            }
            FrontendRequest::EnableEmulation => {
                self.tap_gate.consent();
                self.emulation.reenable();
            }
            FrontendRequest::Enumerate() => self.enumerate(),
            FrontendRequest::UpdateFixIps(handle, fix_ips) => {
                self.update_fix_ips(handle, fix_ips);
                self.save_config();
            }
            FrontendRequest::UpdateLabel(handle, label) => {
                if self.client_manager.set_label(handle, label) {
                    self.broadcast_client(handle);
                    self.save_config();
                }
            }
            FrontendRequest::UpdateHostname {
                handle,
                hostname,
                fingerprint,
            } => {
                if !self.still_as_shown(handle, fingerprint.as_deref(), "renamed") {
                    return;
                }
                self.update_hostname(handle, hostname);
                self.save_config();
            }
            FrontendRequest::UpdatePort(handle, port) => {
                self.update_port(handle, port);
                self.save_config();
            }
            FrontendRequest::UpdatePosition(handle, pos) => {
                self.update_pos(handle, pos);
                self.save_config();
            }
            FrontendRequest::UpdateGeometry(handle, geometry) => {
                self.update_geometry(handle, geometry);
                self.save_config();
            }
            FrontendRequest::ResolveDns(handle) => self.resolve(handle),
            FrontendRequest::Sync => self.sync_frontend(),
            FrontendRequest::RemoveAuthorizedKey(key) => {
                self.remove_authorized_key(key);
                self.save_config();
            }
            FrontendRequest::SetLabel(fp, label) => {
                self.set_label(fp, label);
                self.save_config();
            }
            FrontendRequest::SaveConfiguration => self.save_config(),
            // Queued behind everything the requests before it caused.
            FrontendRequest::Barrier(n) => self.notify_frontend(FrontendEvent::Barrier(n)),
            FrontendRequest::OpenPairing => {
                self.prompt_gate.open(self.pairing_now());
                log::info!(
                    "add device opened: pairing requests may prompt for the next {} s",
                    crate::prompt_gate::PromptGate::WINDOW.as_secs()
                );
                self.publish_pairing_window();
            }
            // Not behind `refuse_while_remotely_driven`: like removal, it only
            // takes permission away, and a peer driving this machine gains
            // nothing by clicking it.
            FrontendRequest::DisableClipboard(fp) => self.disable_clipboard(fp),
            // Widens trust, so a peer driving this machine may not give it.
            FrontendRequest::ConfirmPairing {
                fingerprint,
                number,
            } => {
                if self.refuse_while_remotely_driven(PAIRING_NOT_FINISHED, "confirm a pairing") {
                    return;
                }
                self.answer_pairing(fingerprint, number);
            }
            // Only takes away, like removal.
            FrontendRequest::CancelPairing(fingerprint) => self.cancel_pairing(fingerprint),
            // Behind it, like a grant: it widens a pairing, and a peer driving
            // this machine could click it for itself.
            FrontendRequest::EnableClipboard(fp) => {
                // Not said as a refused grant: `hops cli authorize-key` reads
                // any notice that begins that way as its own grant refused.
                if self.refuse_while_remotely_driven(
                    "The clipboard is still off",
                    "turn the clipboard on",
                ) {
                    return;
                }
                self.enable_clipboard(fp);
            }
        }
    }

    /// The time the pairing window is measured against: the monotonic clock,
    /// moved on by a test that lets a window close without waiting for it.
    fn pairing_now(&self) -> Instant {
        let now = Instant::now();
        #[cfg(test)]
        let now = now
            + std::time::Duration::from_millis(
                self.pairing_skew.load(std::sync::atomic::Ordering::Relaxed),
            );
        now
    }

    /// Tell every frontend how long pairing prompts may still appear here.
    fn publish_pairing_window(&mut self) {
        let seconds = self
            .prompt_gate
            .remaining(self.pairing_now())
            .map_or(0, |left| left.as_secs().max(1) as u32);
        self.notify_frontend(FrontendEvent::PairingOpen { seconds });
    }

    fn save_config(&mut self) {
        let clients = self.client_manager.clients();
        let clients = clients
            .iter()
            .map(|(c, s)| crate::client::config_entry(c, s))
            .collect();
        self.config.set_clients(clients);
        // A CACHE, written and never read back as authority. It exists so an
        // older build, or a human reading the file, still sees who is trusted —
        // but the daemon answers every trust question from the sealed store.
        let cache = self.trust.read().expect("lock").config_cache();
        let written: Vec<String> = cache.keys().cloned().collect();
        self.config.set_authorized_keys(cache);
        // Removing a device forgets it: the table an earlier build kept its
        // removals in goes at the first save (#184).
        self.config.clear_revoked_fingerprints();
        let saved = self.config.write_back();
        if saved.is_ok() {
            // Recorded only once the file lists them: a device the cache
            // does not list cannot be removed from it. While a trust change
            // waits to reach disk, a device forgotten in memory may still be
            // trusted there, so nothing recorded is dropped until it lands.
            let unsaved = self.trust_saver.is_pending();
            // A machine listed to be paired again (#231) is not in the cache,
            // so this save dropped its line from a list an older build wrote:
            // the file's lack of it from now on is not a removal.
            let dropped: Vec<String> = self
                .trust
                .read()
                .expect("lock")
                .every_to_pair_again()
                .map(|(fp, _)| fp.to_string())
                .collect();
            let recorded = self
                .cache_listed
                .record_keeping(written, unsaved)
                .and_then(|()| self.cache_listed.unrecord(dropped));
            if let Err(e) = recorded {
                log::warn!("could not record which devices config.toml lists: {e}");
            }
        }
        if let Err(e) = saved {
            log::warn!("failed to write config: {e}");
            // The change is in memory only, for one when the file does not
            // parse and is left as it is: say so, or it looks saved until the
            // next start.
            self.notify_frontend(FrontendEvent::Error(format!(
                "{}: {e}",
                hops_ipc::NOT_SAVED
            )));
        }
    }

    fn handle_config_change(&mut self) {
        // Only what the edit changed. A device whose entry reads the same keeps
        // its handle, connection and capture; one whose entry changed or went
        // is removed, and its replacement gets a handle never used before. So
        // no handle a frontend or a dial holds can come to name another
        // device (#94, #97).
        let plan = self.client_manager.plan_reload(self.config.clients());
        log::info!(
            "config reloaded: {} device(s) replaced or removed, {} added",
            plan.stale.len(),
            plan.fresh.len()
        );
        for h in plan.stale {
            self.remove_client(h);
        }
        for c in plan.fresh {
            let handle = self.client_manager.add_with_config(c);
            log::info!("added client {handle}");
            let (c, s) = self.client_manager.get_state(handle).unwrap();
            if s.active {
                self.client_manager.deactivate_client(handle);
                self.activate_client(handle);
            }
            self.notify_frontend(FrontendEvent::Created(handle, c, s));
        }
        let release_bind = self.config.release_bind();
        self.capture.set_release_bind(release_bind);
        // The config reload door, closed. This block used to adopt the on-disk
        // allowlist wholesale — `live.clone_from(&authorized_keys)` — so one
        // appended line, typed at the keyboard or written by anything running
        // as the user, was a permanent trust grant with no dialog and no IPC
        // token. Trust no longer lives here: `[authorized_fingerprints]` is a
        // cache this daemon writes and never reads, and the sealed store is the
        // only authority. A config change grants nothing; what it can do is
        // take a device away, below.
        //
        // A hand-edited config is still exactly where a stale outbound pin gets
        // reintroduced, so that check stays — against the store.
        let stale = {
            let trust = self.trust.read().expect("lock");
            drop_untrusted_pins(&self.client_manager, &trust)
        };
        for h in stale {
            self.broadcast_client(h);
        }
        // A device removed from the cache in the file, by hand or by an older
        // build, is removed here too, once the file has settled: each reload
        // moves the check on, so it reads the file after the last write.
        self.removal_check = Some(tokio::time::Instant::now() + crate::cache_listed::SETTLE);
        self.sync_frontend();
        #[cfg(test)]
        self.config_signals.reloaded.notify_one();
    }

    /// Forget each device removed from the cache in config.toml, as both the
    /// last reload and a read of the file now find it. A line added there
    /// grants nothing.
    fn check_removals(&mut self) {
        self.removal_check = None;
        let removed = {
            let granted = removable_from_the_file(&self.trust.read().expect("lock"));
            self.cache_listed
                .removed(&granted, self.config.listed_as_trusted().as_ref())
        };
        let removed = if removed.is_empty() {
            removed
        } else {
            crate::cache_listed::confirmed(removed, self.config.listed_on_disk().as_ref())
        };
        if !removed.is_empty() {
            let forgotten: Vec<crate::cache_listed::Forgotten> = {
                let trust = self.trust.read().expect("lock");
                removed.iter().map(|fp| forgotten_as(&trust, fp)).collect()
            };
            for fp in removed {
                self.remove_authorized_key(fp);
            }
            self.notify_frontend(FrontendEvent::Error(crate::cache_listed::notice(
                &forgotten,
            )));
        }
        #[cfg(test)]
        self.config_signals.checked.notify_one();
    }

    async fn handle_frontend_pending(&mut self) {
        while let Some(event) = self.pending_frontend_events.pop_front() {
            self.frontend_listener.broadcast(event).await;
        }
    }

    fn handle_emulation_event(&mut self, event: EmulationEvent) {
        match event {
            // Raised only while the backend runs: a refused one is
            // `EmulationFailed`, which names what to grant (#238).
            EmulationEvent::BackendDegraded(name) => {
                log::error!(
                    "input emulation runs the {name} backend — incoming input is \
                     being DISCARDED"
                );
                self.notify_frontend(FrontendEvent::Error(discarding_notice(&name)));
                self.emulation_discards = Some(name);
            }
            EmulationEvent::ConnectionAttempt { fingerprint, addr } => {
                self.raise_connection_attempt(fingerprint, AttemptOrigin::Inbound, Some(addr));
            }
            EmulationEvent::WithoutHybrid { addr } => {
                let handles = self.client_manager.handles_with_ip(addr.ip());
                if handles.is_empty() {
                    log::warn!(
                        "{addr} offered only classical key exchange: a hops older than \
                         v0.13.1, refused (#18)"
                    );
                }
                for handle in handles {
                    self.tell_without_hybrid(handle, addr, Instant::now());
                }
            }
            EmulationEvent::Entered {
                addr,
                pos,
                fingerprint,
            } => {
                // Log the crossing exactly once: `insert` returns true only on the
                // real cross-on transition, not on the sender's redundant Enter
                // re-sends (which all land here while it waits for the Ack).
                if self.currently_controlling.insert(addr) {
                    Lifecycle::Entered { addr, pos }.log();
                }
                // connection-level registration / frontend (deduped separately)
                if !self.incoming_conns.contains(&addr) {
                    self.add_incoming(addr, pos, fingerprint.clone());
                    self.notify_frontend(FrontendEvent::DeviceEntered {
                        fingerprint,
                        addr,
                        pos,
                    });
                } else {
                    self.update_incoming(addr, pos, fingerprint);
                }
            }
            EmulationEvent::RemovedBy { fingerprint } => {
                self.forget_machine_that_removed_this_one(fingerprint);
            }
            EmulationEvent::Disconnected { addr } => {
                self.currently_controlling.remove(&addr);
                // The frontend was told about the connection when it was made,
                // whether or not the peer ever crossed, so it is told about
                // its end either way. Otherwise a peer that connected and
                // never crossed shows as connected until the app restarts
                // (#34).
                let connected = self.connected_peers.remove(&addr).is_some();
                let entered = self.remove_incoming(addr).is_some();
                if connected || entered {
                    Lifecycle::Disconnected { addr }.log();
                    self.notify_frontend(FrontendEvent::IncomingDisconnected(addr));
                }
            }
            EmulationEvent::PortChanged(port) => match port {
                Ok(port) => {
                    self.port = port;
                    self.notify_frontend(FrontendEvent::PortChanged(port, None));
                }
                Err(e) => self
                    .notify_frontend(FrontendEvent::PortChanged(self.port, Some(format!("{e}")))),
            },
            EmulationEvent::EmulationDisabled => {
                self.permission_watch.stopped(Side::Emulation);
                self.emulation_status = EmulationState::Disabled;
                self.emulation_discards = None;
                self.notify_frontend(FrontendEvent::EmulationStatus(
                    self.emulation_status.clone(),
                ));
            }
            EmulationEvent::EmulationEnabled { needs } => {
                self.permission_watch
                    .started(Side::Emulation, !needs.is_empty());
                self.emulation_status = EmulationState::Enabled;
                self.emulation_discards = None;
                self.notify_frontend(FrontendEvent::EmulationStatus(
                    self.emulation_status.clone(),
                ));
            }
            // A backend that was never created never said it stopped, so the
            // permission watch hears of it here, as it does for capture.
            EmulationEvent::EmulationFailed(fault) => {
                self.permission_watch.stopped(Side::Emulation);
                self.emulation_status = EmulationState::Failed(fault);
                self.emulation_discards = None;
                self.notify_frontend(FrontendEvent::EmulationStatus(
                    self.emulation_status.clone(),
                ));
            }
            EmulationEvent::ReleaseNotify => self.capture.release(),
            EmulationEvent::EdgePushed { addr, side } => {
                // Adaptive edge (receiver side): the controlling peer's cursor
                // was deliberately pushed past `side`. Hand control back only
                // if that is the edge the peer entered from — same semantics
                // as the capture-side barrier in CaptureBegin below, which
                // stays active as a redundant path; `currently_controlling`
                // dedupes whichever fires second.
                let entered_here = self
                    .incoming_conn_info
                    .values()
                    .any(|i| i.addr == addr && i.pos == side);
                if entered_here && self.currently_controlling.remove(&addr) {
                    Lifecycle::Left { addr }.log();
                    self.emulation.send_leave_event(addr);
                }
            }
            EmulationEvent::Connected { addr, fingerprint } => {
                Lifecycle::Connected {
                    addr,
                    fingerprint: &fingerprint,
                }
                .log();
                self.connected_peers.insert(addr, fingerprint.clone());
                self.notify_frontend(FrontendEvent::DeviceConnected { addr, fingerprint });
            }
            EmulationEvent::PeerHello {
                fingerprint,
                commit,
            } => {
                // Stamp the commit on the device pinned to the certificate
                // this connection presented. None for an incoming-only
                // setup: there is nowhere to display the version then.
                for handle in self.client_manager.pinned_to(&fingerprint) {
                    self.client_manager.set_peer_commit(handle, Some(commit));
                    self.broadcast_client(handle);
                }
            }
            EmulationEvent::PeerCaps { fingerprint, flags } => {
                // Mirror PeerHello. These bits decide what this machine
                // sends the device, so a machine that only shares its
                // address must not set them.
                for handle in self.client_manager.pinned_to(&fingerprint) {
                    self.client_manager.set_peer_caps(handle, Some(flags));
                    self.broadcast_client(handle);
                }
            }
        }
    }

    fn handle_capture_event(&mut self, event: ICaptureEvent) {
        match event {
            ICaptureEvent::CaptureBegin(handle) => {
                // we entered the capture zone for an incoming connection
                // => notify it that its capture should be released
                if let Some(incoming) = self.incoming_conn_info.get(&handle) {
                    let addr = incoming.addr;
                    // log the cross-off once (this barrier can re-fire per move)
                    if self.currently_controlling.remove(&addr) {
                        Lifecycle::Left { addr }.log();
                    }
                    self.emulation.send_leave_event(addr);
                }
            }
            ICaptureEvent::CaptureDisabled => {
                self.permission_watch.stopped(Side::Capture);
                self.capture_status = CaptureState::Disabled;
                self.notify_frontend(FrontendEvent::CaptureStatus(self.capture_status.clone()));
            }
            ICaptureEvent::CaptureEnabled => {
                // Capture's backend checks its own permissions while it runs.
                self.permission_watch.started(Side::Capture, false);
                self.capture_status = CaptureState::Enabled;
                self.notify_frontend(FrontendEvent::CaptureStatus(self.capture_status.clone()));
            }
            ICaptureEvent::CaptureFailed(fault) => {
                // A backend that was never created never said it stopped.
                self.permission_watch.stopped(Side::Capture);
                self.capture_status = CaptureState::Failed(fault);
                self.notify_frontend(FrontendEvent::CaptureStatus(self.capture_status.clone()));
            }
            ICaptureEvent::ClientEntered(handle) => {
                log::info!("entering client {handle} ...");
                self.spawn_hook_command(handle);
            }
            // The pointer stayed here: say why where the user can see it,
            // or the machine just seems to ignore the edge (#115).
            ICaptureEvent::CrossingRefused { handle, reason } => {
                self.notify_frontend(FrontendEvent::CrossingRefused { handle, reason });
            }
        }
    }

    /// A machine appeared on or vanished from the local network.
    ///
    /// Nothing here grants anything. The claimed fingerprint is an
    /// unauthenticated assertion by whatever is on the LAN — it is kept so the
    /// UI can label a row and hide devices already paired, and so a mismatch
    /// against the certificate actually presented is visible. Trust is still
    /// decided by the TLS leaf on connect.
    fn handle_discovery_event(&mut self, event: Option<DiscoveryEvent>) {
        let Some(event) = event else { return };
        match event {
            DiscoveryEvent::Quiet => {
                let check = if cfg!(target_os = "macos") {
                    "; if other machines here run hops, check System Settings → Privacy & \
                     Security → Local Network, where hops must be on"
                } else {
                    ""
                };
                log::warn!("network discovery has heard no other machine since it started{check}");
                self.discovery_quiet = true;
            }
            DiscoveryEvent::Found(peer) => {
                // Something answered: whatever the list shows, it is not
                // silence.
                let was_quiet = std::mem::take(&mut self.discovery_quiet);
                // mDNS re-announces constantly, per interface, with different
                // address subsets each time. Only a real change is worth
                // telling the frontend about.
                if !self.discovered.found(peer, Instant::now()) && !was_quiet {
                    return;
                }
            }
            DiscoveryEvent::Lost(label) => match self.discovered.lost(&label) {
                Some(p) => {
                    log::info!(
                        "{:?} stopped announcing itself on the local network",
                        p.label
                    )
                }
                None => return,
            },
        }
        self.publish_discovered();
    }

    /// Send the current network list to the frontend, minus anything already
    /// configured or already trusted — a machine you have is not a machine to
    /// add. Matching is by CLAIMED fingerprint, which is safe here because the
    /// failure mode is only that an already-paired device is offered again.
    fn publish_discovered(&mut self) {
        let configured: HashSet<String> = self
            .client_manager
            .get_client_states()
            .into_iter()
            .filter_map(|(_, _, s)| s.peer_fingerprint)
            .collect();
        let trust = self.trust.read().expect("lock");
        let peers: Vec<DiscoveredDevice> = self
            .discovered
            .iter()
            .filter(|p| match &p.claimed_fingerprint {
                // `has_live_lease`, so a device whose lease lapsed, or that
                // was removed, reappears as discoverable and can be re-added.
                Some(fp) => !configured.contains(fp) && !trust.has_live_lease(fp),
                None => true,
            })
            .map(|p| DiscoveredDevice {
                label: p.label.clone(),
                claimed_fingerprint: p.claimed_fingerprint.clone(),
                addrs: p.addrs.clone(),
            })
            .collect();
        drop(trust);
        self.notify_frontend(FrontendEvent::Discovered {
            active: self.discovery.is_some(),
            peers,
            quiet: self.discovery_quiet,
        });
    }

    fn handle_resolver_event(&mut self, event: DnsEvent) {
        let handle = match event {
            DnsEvent::Resolving(handle) => {
                self.client_manager.set_resolving(handle, true);
                handle
            }
            DnsEvent::Resolved(handle, hostname, ips) => {
                self.client_manager.set_resolving(handle, false);
                if let Err(e) = &ips {
                    log::warn!("could not resolve {hostname}: {e}");
                    // ...and tell the user. Before this, a typo'd or unresolvable
                    // name left the card reading "unresolved" forever with the
                    // reason visible only in the log, so the user's model was
                    // "hops is still thinking about it".
                    if self
                        .refusal_notices
                        .due(handle, NOT_RESOLVED, Instant::now())
                    {
                        self.notify_frontend(FrontendEvent::Error(format!(
                            "Could not find \"{hostname}\" on the network. \
                             Check the spelling, or use its IP address."
                        )));
                    }
                }
                let ips = ips.unwrap_or_default();
                self.client_manager.set_dns_ips(handle, ips);
                handle
            }
        };
        self.broadcast_client(handle);
    }

    fn resolve(&self, handle: ClientHandle) {
        if let Some(hostname) = self.client_manager.get_hostname(handle) {
            self.resolver.resolve(handle, hostname);
        }
    }

    fn sync_frontend(&mut self) {
        // First, before any state: a frontend that receives state without it
        // knows this daemon predates the event, and so is another build.
        self.notify_frontend(FrontendEvent::DaemonBuild(crate::config::this_build()));
        self.publish_pairing_window();
        self.enumerate();
        // Tell a newly-attached frontend whether we are LOOKING, before anything
        // has been found. `publish_discovered` was reachable only from
        // `handle_discovery_event`, so on a machine that discovers nothing —
        // or every time a GUI attached — the frontend never learned discovery
        // was running and rendered no network section at all. That is exactly
        // the silence #141 set out to remove; the render was fixed and the
        // publish was not.
        self.publish_discovered();
        self.notify_frontend(FrontendEvent::EmulationStatus(
            self.emulation_status.clone(),
        ));
        // After the state, which a frontend lets replace this notice.
        if let Some(name) = self.emulation_discards.clone() {
            self.notify_frontend(FrontendEvent::Error(discarding_notice(&name)));
        }
        self.notify_frontend(FrontendEvent::CaptureStatus(self.capture_status.clone()));
        // Before the port: a machine that only dials out binds none, and its
        // configured port is not one anything can reach (#15).
        self.notify_frontend(FrontendEvent::Listening(self.listening));
        self.notify_frontend(FrontendEvent::PortChanged(self.port, None));
        // A frontend that attaches while a trust change is still unsaved is
        // told, or the only notice went to no one.
        let unsaved = self.trust_saver.pending_notice();
        self.tell_trust_saved(unsaved);
        if let Some(forgotten) = self.forgotten_at_start.clone() {
            self.notify_frontend(FrontendEvent::Error(forgotten));
        }
        self.notify_frontend(FrontendEvent::PublicKeyFingerprint(
            self.public_key_fingerprint.clone(),
        ));
        // A freshly-attached frontend must learn the denylist and each
        // pairing's clipboard too, or it renders revoked devices as strangers
        // and every switch as unknown until the next change.
        self.publish_trust();
        // re-emit current incoming connections so a freshly-attached UI knows
        // which trusted peers are connected right now, not just from future events
        let connected: Vec<(SocketAddr, String)> = self
            .connected_peers
            .iter()
            .map(|(addr, fp)| (*addr, fp.clone()))
            .collect();
        for (addr, fingerprint) in connected {
            self.notify_frontend(FrontendEvent::DeviceConnected { addr, fingerprint });
        }
        // Last, after the trusted set: a frontend drops a prompt for a machine
        // it believes is already trusted.
        self.replay_pending_attempts();
        // and a number on screen here, or the attaching app shows none (#167)
        let checks: Vec<(String, Ceremony)> = self
            .ceremonies
            .iter()
            .map(|(fp, c)| (fp.clone(), c.clone()))
            .collect();
        for (fingerprint, c) in checks {
            self.notify_frontend(FrontendEvent::PairingCheck {
                fingerprint,
                addr: Some(c.addr),
                check: c.check(),
                answered: c.answered,
            });
        }
    }

    const ENTER_HANDLE_BEGIN: u64 = u64::MAX / 2 + 1;

    fn add_incoming(&mut self, addr: SocketAddr, pos: Position, fingerprint: String) {
        let handle = Self::ENTER_HANDLE_BEGIN + self.next_trigger_handle;
        self.next_trigger_handle += 1;
        self.capture.create(handle, pos, CaptureType::EnterOnly);
        self.incoming_conns.insert(addr);
        self.incoming_conn_info.insert(
            handle,
            Incoming {
                fingerprint,
                addr,
                pos,
            },
        );
    }

    fn update_incoming(&mut self, addr: SocketAddr, pos: Position, fingerprint: String) {
        let incoming = self
            .incoming_conn_info
            .iter_mut()
            .find(|(_, i)| i.addr == addr)
            .map(|(_, i)| i)
            .expect("no such client");
        let mut changed = false;
        if incoming.fingerprint != fingerprint {
            incoming.fingerprint = fingerprint.clone();
            changed = true;
        }
        if incoming.pos != pos {
            incoming.pos = pos;
            changed = true;
        }
        if changed {
            self.remove_incoming(addr);
            self.add_incoming(addr, pos, fingerprint.clone());
            self.notify_frontend(FrontendEvent::IncomingDisconnected(addr));
            self.notify_frontend(FrontendEvent::DeviceEntered {
                fingerprint,
                addr,
                pos,
            });
        }
    }

    fn remove_incoming(&mut self, addr: SocketAddr) -> Option<SocketAddr> {
        let handle = self
            .incoming_conn_info
            .iter()
            .find(|(_, incoming)| incoming.addr == addr)
            .map(|(k, _)| *k)?;
        self.capture.destroy(handle);
        self.incoming_conns.remove(&addr);
        self.incoming_conn_info
            .remove(&handle)
            .map(|incoming| incoming.addr)
    }

    fn notify_frontend(&mut self, event: FrontendEvent) {
        self.pending_frontend_events.push_back(event);
        self.frontend_event_pending.notify_one();
    }

    fn add_authorized_key(
        &mut self,
        desc: String,
        fp: String,
        controller: hops_ipc::Controller,
        clipboard: bool,
    ) {
        // Canonicalise first, so the grant lands on the one record the TLS
        // doors look up (issue #67).
        let Some(fp) = hops_ipc::identity::canonical_fingerprint(&fp) else {
            log::warn!("refusing to authorize {fp:?}: not a valid fingerprint");
            self.notify_frontend(FrontendEvent::Error(format!(
                "{}: that is not a valid device fingerprint.",
                hops_ipc::GRANT_REFUSED
            )));
            return;
        };
        // A device removed here is a stranger again, and is approved like
        // one: only from a prompt its pairing window admitted, and granting
        // nothing until both machines confirm the number (#184, #195, #167).
        // What the card was answered; see `grant_for_attempt`. A prompt whose
        // pairing window has closed grants nothing.
        let now = self.pairing_now();
        let attempt = self.pending_attempts.take(&self.prompt_gate, &fp, now);
        let origin = attempt.map(|a| a.origin);
        // The lock is taken on one line on purpose: the named-door guard scans
        // for that call, and a chain split across lines drops this door out of
        // its match set without failing anything.
        let issued = {
            let mut trust = self.trust.write().expect("lock");
            grant_for_attempt(&mut trust, &fp, &desc, origin, controller, clipboard)
        };
        if let Err(e) = issued {
            log::warn!("refusing to authorize {fp}: {e}");
            // Said to the frontend too: a refusal only the log knew about let
            // `hops cli authorize-key` report success for a grant never made.
            // Every refusal of a grant begins with GRANT_REFUSED, which is how
            // the command tells one from any other notice.
            let why = match e {
                GrantRefused::NoAttempt => "no pairing request from that device is waiting. \
                     A request can be approved only until the pairing window that \
                     admitted it closes. Open add device, connect from that device, \
                     then approve it."
                    .to_string(),
                GrantRefused::Store(e) => e.to_string(),
            };
            self.notify_frontend(FrontendEvent::Error(format!(
                "{}: {why}",
                hops_ipc::GRANT_REFUSED
            )));
            return;
        }
        // Named by the label the store kept: it sanitises at the door.
        let (stored, pairing) = {
            let trust = self.trust.read().expect("lock");
            (trust.label(&fp).unwrap_or_default(), trust.is_pairing(&fp))
        };
        if pairing {
            // A new pairing: it grants nothing until the number is confirmed
            // on both machines, and it must start within the window (#167).
            log::info!(
                "approved {}: pairing finishes once both machines confirm the number",
                named(&stored, &fp)
            );
            self.approved.insert(
                fp.clone(),
                Approved {
                    at: Instant::now(),
                    addr: attempt.and_then(|a| a.addr),
                    knocked: origin == Some(AttemptOrigin::Inbound),
                },
            );
        }
        self.persist_trust(format!("trusting {}", named(&stored, &fp)));
        self.publish_trust();
    }

    /// A dial that ended in a way the person here may need telling about.
    ///
    /// Each refusal was caused by someone at this machine, crossing to the
    /// device or adding it, so each is an error they can act on (#150, #171),
    /// once a minute per device at most. The exception is a device being
    /// added: the machine it names may simply not have approved this one yet,
    /// which is the expected state of a pairing in progress, so that is
    /// activity until adding ends, and adding says so if it runs out of time.
    /// Tell the person that device `handle`, at `addr`, runs a hops that
    /// offers only classical key exchange, at most once a quiet period.
    fn tell_without_hybrid(&mut self, handle: ClientHandle, addr: SocketAddr, now: Instant) {
        if !self.refusal_notices.due(handle, "without-hybrid", now) {
            return;
        }
        let name = self.device_name(handle);
        log::warn!("{name} at {addr} offers only classical key exchange: hops older than v0.13.1");
        self.notify_frontend(FrontendEvent::Error(without_hybrid_notice(&name)));
    }

    fn handle_dial_refusal(&mut self, refusal: DialRefusal) {
        let now = Instant::now();
        match refusal {
            DialRefusal::Untrusted {
                fingerprint: fp,
                addr,
            } => {
                // only prompt if it really is untrusted — a racing dial can
                // report a fingerprint that was authorized in the meantime
                let known = self.trust.read().expect("lock").we_may_drive(&fp);
                if !known {
                    log::info!("untrusted receiver {fp} — raising an approval prompt");
                    // On one line: the provenance guard reads the call's line.
                    self.raise_connection_attempt(fp, AttemptOrigin::OutboundDial, Some(addr));
                }
            }
            DialRefusal::PairAgain {
                handle,
                fingerprint,
                addr,
            } => {
                self.pin_to_listed(handle, &fingerprint, addr);
                // Then told as any dial to it is: it must be paired again.
                self.handle_dial_refusal(DialRefusal::Untrusted { fingerprint, addr });
            }
            DialRefusal::RefusedByPeer {
                handle,
                fingerprint,
                addr,
            } => {
                // The name it was given here, even by an approval still
                // waiting for its number: unlike `device_name`, which will not
                // call an unconfirmed approval a pairing, this notice is about
                // that very approval, and the name is the one just typed. A
                // refusal can also arrive before the device is pinned to the
                // machine that answered.
                let label = self.trust.read().expect("lock").label(&fingerprint);
                let name = label
                    .filter(|l| !l.is_empty())
                    .unwrap_or_else(|| self.device_name(handle));
                if self.adding.contains_key(&handle) {
                    if self.refusal_notices.due(handle, "waiting", now) {
                        self.notify_frontend(FrontendEvent::Activity(format!(
                            "Waiting for {name} to approve this machine: open add device on \
                             {name} to see its request."
                        )));
                    }
                } else if self.refusal_notices.due(handle, "refused", now) {
                    log::warn!("{name} at {addr} refused this machine");
                    self.notify_frontend(FrontendEvent::Error(format!(
                        "{name} refused the connection: it does not let this machine control \
                         it. To pair again, open add device on {name}, then move the pointer \
                         across again."
                    )));
                }
            }
            DialRefusal::Forgotten {
                handle,
                fingerprint,
                addr,
            } => {
                // Refused as a machine it holds no pairing with, by a machine
                // this one holds a pairing with: it removed this machine
                // (#184). Not while adding it, when it may simply not have
                // approved this one yet, and not for a machine this one never
                // paired with, whose refusal says nothing new.
                let paired = {
                    let trust = self.trust.read().expect("lock");
                    trust.is_known(&fingerprint) && !trust.is_pairing(&fingerprint)
                };
                if self.adding.contains_key(&handle) || !paired {
                    self.handle_dial_refusal(DialRefusal::RefusedByPeer {
                        handle,
                        fingerprint,
                        addr,
                    });
                    return;
                }
                // The card says so and offers to remove it, rather than this
                // machine deleting its own pairing unasked: that is harder to
                // make sense of than a card that asks.
                if self.client_manager.set_removed_by_peer(handle, true) {
                    self.broadcast_client(handle);
                }
                if self.refusal_notices.due(handle, "removed", now) {
                    let name = self.device_name(handle);
                    log::warn!("{name} at {addr} ({fingerprint}) no longer trusts this machine");
                    self.notify_frontend(FrontendEvent::Error(format!(
                        "{name} no longer trusts this machine: it removed this machine. Remove \
                         {name} here; to use it again, pair the two machines again."
                    )));
                }
            }
            DialRefusal::RemovedBy {
                handle: _,
                fingerprint,
            } => self.forget_machine_that_removed_this_one(fingerprint),
            DialRefusal::NotThePinnedMachine { handle, seen } => {
                if !self.refusal_notices.due(handle, "not-pinned", now) {
                    return;
                }
                let name = self.device_name(handle);
                let answered = seen.first().map(|(addr, fp)| {
                    let label = self.trust.read().expect("lock").label(fp);
                    (
                        addr.ip().to_string(),
                        label
                            .filter(|l| !l.is_empty())
                            .unwrap_or_else(|| "another paired machine".to_owned()),
                    )
                });
                let (addr, other) = answered.unwrap_or_else(|| {
                    (
                        "Its address".to_owned(),
                        "another paired machine".to_owned(),
                    )
                });
                self.notify_frontend(FrontendEvent::Error(format!(
                    "{addr} answered for {name} as {other}, so hops did not connect to it. \
                     Check {name}'s address or hostname."
                )));
            }
            DialRefusal::WontDrive {
                handle,
                fingerprint,
                addr,
            } => {
                if !self.refusal_notices.due(handle, "wont-drive", now) {
                    return;
                }
                let name = self.device_name(handle);
                log::warn!("{name} at {addr} ({fingerprint}) refused to control this machine");
                self.notify_frontend(FrontendEvent::Error(format!(
                    "{name} refused this machine's connection: it holds no pairing that lets \
                     it control this machine. To pair again, open add device on {name}."
                )));
            }
            DialRefusal::WithoutHybrid { handle, addr } => {
                self.tell_without_hybrid(handle, addr, now);
            }
            DialRefusal::OlderVersion { handle, addr } => {
                if !self.refusal_notices.due(handle, "older-version", now) {
                    return;
                }
                let name = self.device_name(handle);
                log::warn!("{name} at {addr} runs hops v0.12 or earlier");
                self.notify_frontend(FrontendEvent::Error(format!(
                    "{name} runs hops v0.12 or earlier, which this version cannot connect to: \
                     v0.13 listens on port {} and lets a controlled machine dial out. Update \
                     hops on {name}.",
                    hops_ipc::DEFAULT_PORT
                )));
            }
            DialRefusal::NotResolved { handle, hostname } => {
                // A lookup the dial-out started before the device was
                // renamed says nothing about the name it has now. Told, it
                // names a name the person has already changed, and takes
                // the one notice the new name gets.
                if self.client_manager.get_hostname(handle).as_deref() != Some(hostname.as_str()) {
                    log::debug!("client {handle}: {hostname} is no longer its name");
                    return;
                }
                if !self.refusal_notices.due(handle, NOT_RESOLVED, now) {
                    return;
                }
                let name = self.device_name(handle);
                log::warn!("{name}: {hostname} resolves to no address to dial");
                self.notify_frontend(FrontendEvent::Error(format!(
                    "Could not find \"{hostname}\" on the network, so this machine cannot dial \
                     {name}. hops keeps looking. Check the spelling, or use its IP address."
                )));
            }
            DialRefusal::OldPort { handle, addr } => {
                if !self.refusal_notices.due(handle, "old-port", now) {
                    return;
                }
                let name = self.device_name(handle);
                log::warn!("{name} answers only at {addr}, the port hops used before v0.13");
                self.notify_frontend(FrontendEvent::Error(format!(
                    "{name} listens on port {}, the port hops used before v0.13, and this \
                     machine dials it on {}. Remove the port line from {name}'s config.toml, \
                     or set this device's port to {}.",
                    addr.port(),
                    hops_ipc::DEFAULT_PORT,
                    addr.port()
                )));
            }
            DialRefusal::Conflict { handle, .. } => {
                if !self.refusal_notices.due(handle, "conflict", now) {
                    return;
                }
                let name = self.device_name(handle);
                self.notify_frontend(FrontendEvent::Error(format!(
                    "{name}'s addresses answered as different machines, so hops connected to \
                     none of them. Check that its address or hostname reaches {name} only."
                )));
            }
        }
    }

    /// A machine this one may drive dialled it to be driven (#15). Its link
    /// goes to the device pinned to that machine, found by the fingerprint it
    /// proved and never by the address it came from. With none pinned, it
    /// goes to the device whose own dial read that fingerprint, which is
    /// pinned to it and keeps its name, edge and addresses (#257). A machine
    /// with neither gets a device, pinned to it and with no address: only
    /// its own dial reaches it.
    fn handle_dialled_in(&mut self, dialled: crate::listen::DialledIn) {
        let fp = dialled.fingerprint.clone();
        let handle = match self.client_manager.claim_for_dial_in(&fp) {
            Some((handle, false)) => handle,
            Some((handle, true)) => {
                log::info!(
                    "client {handle}: its own dial read {fp}, which dialled this machine to be \
                     driven; pinned to it"
                );
                self.save_config();
                self.broadcast_client(handle);
                handle
            }
            None => self.add_device_that_dials_us(&fp),
        };
        let adopter = self.adopter.clone();
        tokio::task::spawn_local(async move {
            adopter.adopt(handle, dialled).await;
        });
    }

    /// A device for the machine `fp`, which dials this one to be driven by
    /// it and has no device here: named as its pairing is, at the first
    /// free edge, and switched on. With every edge taken it is added
    /// switched off, and the person told, rather than taking another
    /// device's edge.
    fn add_device_that_dials_us(&mut self, fp: &str) -> ClientHandle {
        let label = self
            .trust
            .read()
            .expect("lock")
            .label(fp)
            .filter(|l| !l.is_empty());
        let handle = self.client_manager.add_client();
        if let Err(refused) = self.client_manager.pin(handle, fp.to_string()) {
            log::warn!("client {handle}: not pinned to {fp}: {refused}");
        }
        self.client_manager.set_label(handle, label);
        self.client_manager.set_dials_us(handle, true);
        let free = [
            Position::Right,
            Position::Left,
            Position::Top,
            Position::Bottom,
        ]
        .into_iter()
        .find(|&pos| self.client_manager.client_at(pos).is_none());
        if let Some(pos) = free {
            self.client_manager.set_pos(handle, pos);
        }
        log::info!("added client {handle} for {fp}, which dials this machine to be driven");
        if let Some((c, s)) = self.client_manager.get_state(handle) {
            self.notify_frontend(FrontendEvent::Created(handle, c, s));
        }
        match free {
            Some(_) => self.activate_client(handle),
            None => {
                let name = self.device_name(handle);
                self.notify_frontend(FrontendEvent::Error(format!(
                    "{name} connected to be controlled from this machine, and every edge is \
                     in use, so it was added switched off. Move a device to free an edge, \
                     then switch {name} on."
                )));
            }
        }
        self.save_config();
        handle
    }

    /// What to call device `handle` in a notice: the name it was paired
    /// under, else its hostname, else its first address.
    fn device_name(&self, handle: ClientHandle) -> String {
        let Some((config, state)) = self.client_manager.get_state(handle) else {
            return format!("device {handle}");
        };
        // The name the user gave it (#13), then the paired machine's label,
        // then where it is dialled. An approval whose number nobody confirmed
        // yet is not a pairing, so its label is not the name it was paired
        // under (#167).
        self.client_manager
            .get_label(handle)
            .or_else(|| {
                state.peer_fingerprint.and_then(|fp| {
                    let trust = self.trust.read().expect("lock");
                    if trust.lease(&fp).is_some_and(|l| !l.confirmed) {
                        return None;
                    }
                    trust.label(&fp)
                })
            })
            .filter(|l| !l.is_empty())
            .or(config.hostname)
            .or_else(|| config.fix_ips.first().map(|ip| ip.to_string()))
            .unwrap_or_else(|| format!("device {handle}"))
    }

    /// Refuse a request that WIDENS trust, a grant, confirming a pairing's
    /// number or turning a clipboard on, while a peer is driving this
    /// machine's input (#107, #167).
    ///
    /// On a KVM the pointer is not proof of local presence: a peer that still
    /// holds control can move the cursor onto an approval button and click it,
    /// manufacturing its own consent. Any proof evaluated on the REQUESTING
    /// machine is worthless (it is the adversary, and this is GPLv3 source), so
    /// the only usable check is one this machine makes against state only it
    /// holds — and it already knows when it is being driven.
    ///
    /// Driven means a peer is crossed onto this machine or holds a key or
    /// button down here, and for `QUIET` after its last input, after what it
    /// held was let go, or after it left. Its last event alone is not enough:
    /// a held key repeats here with nothing more sent, and a held button comes
    /// up at the end of its session, completing a click (see
    /// `emulation::Driven`).
    ///
    /// Deliberately NOT applied to revocation: refusing to let you revoke while a
    /// peer is driving you would block the one action you most need in exactly
    /// the moment you need it.
    ///
    /// The notice begins with `refused`, which says what did not happen, and
    /// says what ends the refusal: a peer crossed in keeps it however long it
    /// sits idle, so this machine's own mouse is refused too until the pointer
    /// goes back.
    fn refuse_while_remotely_driven(&mut self, refused: &str, what: &str) -> bool {
        const QUIET: std::time::Duration = std::time::Duration::from_secs(2);
        if !self.emulation.remotely_driven_within(QUIET) {
            return false;
        }
        log::warn!("refusing to {what} — this machine is being driven by a peer right now");
        self.notify_frontend(FrontendEvent::Error(format!(
            "{refused}: this machine is being controlled remotely, so it refused to \
             {what}. Move the pointer back to the machine controlling it, then try \
             again with this machine's own keyboard and mouse."
        )));
        true
    }

    /// Pin device `handle`, pinned to no machine, to `fp`, a machine listed
    /// to pair again that answered the device's dial at `addr` and proved its
    /// key there (#231). The device's card and the listing are then one card,
    /// as one machine is (#12).
    ///
    /// The pin is a measured identity and grants nothing. Every permission is
    /// asked of the trust store by fingerprint, and the store lists that
    /// machine with no lease; the pin only says which machine the device's
    /// address reached, and the dial checks it, failing closed. Pairing it
    /// again through the card grants what the pairing card asks.
    fn pin_to_listed(&mut self, handle: ClientHandle, fp: &str, addr: SocketAddr) {
        let may = may_pin_to_listed(
            &self.client_manager,
            &self.trust.read().expect("lock"),
            handle,
            fp,
            addr,
        );
        if !may {
            return;
        }
        match self.client_manager.pin(handle, fp.to_string()) {
            Ok(true) => {
                log::info!(
                    "client {handle}: {addr} is {fp}, listed to pair again; pinned to it, \
                     granting nothing"
                );
                self.save_config();
                self.broadcast_client(handle);
                // Pinned to a machine with no pairing in force, which the
                // network list still offered.
                self.publish_discovered();
            }
            Ok(false) => {}
            Err(refused) => log::info!("client {handle}: {addr} is {fp}, not pinned: {refused}"),
        }
    }

    /// The name `fp` was listed under, when a build before the trust store
    /// paired it and it has not been paired since (#231).
    fn pair_again_name(&self, fp: &str) -> Option<String> {
        let trust = self.trust.read().expect("lock");
        let listed = trust.to_pair_again(fp)?;
        Some(if listed.label.trim().is_empty() {
            format!("the machine {}", fp.get(..8).unwrap_or(fp))
        } else {
            listed.label.clone()
        })
    }

    /// What this machine holds for `fp`, for a line about refusing it, when
    /// it holds a pairing in force with it. One whose pairing lapsed knocks
    /// as a stranger and pairs again through add device, so it is told as
    /// one.
    fn paired_here(&self, fp: &str) -> Option<crate::prompt_gate::PairedHere> {
        let (name, controlled_from_here) = {
            let trust = self.trust.read().expect("lock");
            if !trust.has_live_lease(fp) {
                return None;
            }
            (trust.label(fp).unwrap_or_default(), trust.we_may_drive(fp))
        };
        let devices = self.client_manager.every_pinned_to(fp);
        let switched_off =
            !devices.is_empty() && devices.iter().all(|&h| !self.client_manager.is_on(h));
        let name = match devices.first() {
            Some(&h) if name.trim().is_empty() => self.device_name(h),
            _ if name.trim().is_empty() => format!("the machine {}", fp.get(..8).unwrap_or(fp)),
            _ => name,
        };
        Some(crate::prompt_gate::PairedHere {
            name,
            controlled_from_here,
            switched_off,
        })
    }

    /// The ONLY path from an approval prompt to the allowlist.
    ///
    /// A machine removed here knocks as a stranger, and like any stranger it
    /// raises a prompt only while someone here has add device open (#195):
    /// it cannot choose the moment the person here is asked (#184).
    fn raise_connection_attempt(
        &mut self,
        fingerprint: String,
        origin: AttemptOrigin,
        addr: Option<SocketAddr>,
    ) {
        // Approved here already, and waiting for its number: the request was
        // answered, and a second prompt for it would only confuse (#167).
        if self.trust.read().expect("lock").is_pairing(&fingerprint) {
            log::debug!("{fingerprint} is mid-pairing here; no prompt for its {origin:?} attempt");
            return;
        }
        let now = self.pairing_now();
        // Only a knock is counted against its address: this machine's own dial
        // is timed by the person here, not by whoever answers it.
        let from = addr
            .filter(|_| origin == AttemptOrigin::Inbound)
            .map(|a| a.ip());
        match self.prompt_gate.admit(&fingerprint, from, now) {
            Admit::Prompt => {}
            Admit::Repeat => return,
            Admit::Throttled => {
                if let Some(line) = self.prompt_gate.note_throttled(addr, now) {
                    log::info!("{line}");
                }
                return;
            }
            Admit::Closed => match origin {
                AttemptOrigin::OutboundDial if self.pair_again_name(&fingerprint).is_some() => {
                    let name = self.pair_again_name(&fingerprint).unwrap_or_default();
                    log::info!(
                        "our dial reached {fingerprint} at {addr:?}, paired with an older \
                         version of hops and not since, and add device is not open"
                    );
                    self.notify_frontend(FrontendEvent::Error(format!(
                        "{name} was paired with an older version of hops and must be paired \
                         again. Open Add device on both machines, choose which machine \
                         controls which, then move the pointer across again."
                    )));
                    return;
                }
                AttemptOrigin::OutboundDial => {
                    log::info!(
                        "our dial reached {fingerprint} at {addr:?}, which is not paired with \
                         this machine, and add device is not open"
                    );
                    // Our own dial reached a machine we are not paired with, so the
                    // person at this one can act on it; a stranger knocking cannot.
                    self.notify_frontend(FrontendEvent::Error(format!(
                        "{} is not paired with this machine. Open Add device on both \
                         machines, then move the pointer across again.",
                        addr.map_or_else(|| "That device".to_owned(), |a| a.to_string())
                    )));
                    return;
                }
                AttemptOrigin::Inbound => {
                    // Nobody here asked for this, and a stranger can cause it at
                    // will: a summarised line in the activity log, never the
                    // error banner (#150, #171).
                    if let Some(mut refused) =
                        self.prompt_gate.note_refusal(&fingerprint, addr, now)
                    {
                        refused.paired = self.paired_here(&fingerprint);
                        refused.pair_again = self.pair_again_name(&fingerprint);
                        log::info!("{}", refused.log_line());
                        self.notify_frontend(FrontendEvent::Activity(refused.notice()));
                    }
                    return;
                }
            },
        }
        match origin {
            AttemptOrigin::OutboundDial => {
                // Say so. A console verb can cause this, and a prompt the console
                // summoned must not look like a peer knocking (#61).
                log::info!(
                    "{fingerprint} at {addr:?} was reached by OUR OWN dial, not by an \
                     unsolicited connection — the prompt will say so, and will show the \
                     address so it can be compared with the one that was typed"
                );
            }
            AttemptOrigin::Inbound => {
                // In the log as well as on screen: with no frontend attached,
                // this line is the only place the request appears (#114).
                if let Some(unlogged) = self.prompt_gate.note_admitted(now) {
                    let from =
                        addr.map_or_else(|| "an unknown address".to_owned(), |a| a.to_string());
                    let more = if unlogged > 0 {
                        format!(" ({unlogged} more requests since the last line were not logged)")
                    } else {
                        String::new()
                    };
                    log::info!(
                        "pairing request from {from}, fingerprint {fingerprint}: before the \
                         pairing window closes, approve it in the app or run \
                         `hops cli authorize-key <name> {fingerprint}`{more}"
                    );
                }
            }
        }
        // Remembered so the grant door mints the capability that matches how
        // this peer actually arrived, rather than a fixed one, and so a frontend
        // that attaches later is shown it.
        self.pending_attempts
            .hold(&self.prompt_gate, fingerprint.clone(), origin, addr, now);
        self.notify_frontend(FrontendEvent::ConnectionAttempt {
            fingerprint,
            origin,
            addr,
        });
    }

    /// Show a newly attached frontend the prompts raised before it attached.
    ///
    /// Without this, a request that arrived while no frontend was connected,
    /// or while one was reconnecting, was never shown to anyone (#114). Only
    /// prompts the gate admitted are held, and only those it would still allow
    /// on screen now are shown again.
    fn replay_pending_attempts(&mut self) {
        let now = self.pairing_now();
        let replay = self.pending_attempts.replay(&self.prompt_gate, now);
        for (fingerprint, attempt) in replay {
            self.notify_frontend(FrontendEvent::ConnectionAttempt {
                fingerprint,
                origin: attempt.origin,
                addr: attempt.addr,
            });
        }
    }

    /// Tear down every live session with `fp`, in both directions.
    ///
    /// Peer identity is checked ONCE, at the TLS handshake, so dropping a key
    /// from the allowlist does nothing to a session that is already up. EVERY
    /// path that removes trust must call this, or "revoke" only hides the card
    /// while the peer keeps driving this machine (or we keep driving theirs).
    /// Cut only the direction that was lost.
    ///
    /// A lease can lapse in one direction while the other is still live — the
    /// two are separate capabilities now — so tearing down both would drop a
    /// session the user still holds. `cut_sessions` remains the both-directions
    /// verb, used by removal, where everything goes.
    fn cut_sessions_dir(&mut self, fp: &str, lost: crate::trust::Caps) {
        use crate::trust::Caps;
        let cut_outbound = lost.contains(Caps::I_MAY_DRIVE);
        let cut_inbound = lost.contains(Caps::DRIVE_ME);
        let (inbound, outbound, peer) = (
            self.revoke_listen.clone(),
            self.revoke_conn.clone(),
            fp.to_string(),
        );
        tokio::task::spawn_local(async move {
            let cut_in = if cut_inbound {
                inbound.close_fingerprint(&peer).await
            } else {
                0
            };
            let cut_out = if cut_outbound {
                outbound.close_fingerprint(&peer).await
            } else {
                0
            };
            if cut_in + cut_out > 0 {
                log::warn!(
                    "{peer}: lease lapsed, cut {cut_in} incoming + {cut_out} outgoing session(s)"
                );
            }
        });
    }

    fn cut_sessions(&mut self, fp: &str) {
        // A pairing under way with it ends too: its connection is in no list
        // the revokers below reach (#167).
        self.end_ceremony(fp);
        // Outbound links are found by the certificate each one proved, not by
        // which device points at it: by the time this runs the device may be
        // deleted, re-addressed, or replaced by a reload, and a lookup by
        // device then closed nothing while the revoked machine kept its link
        // and its clipboard.
        let (inbound, outbound, revoked) = (
            self.revoke_listen.clone(),
            self.revoke_conn.clone(),
            fp.to_string(),
        );
        tokio::task::spawn_local(async move {
            let cut_in = inbound.close_fingerprint(&revoked).await;
            let cut_out = outbound.close_fingerprint(&revoked).await;
            if cut_in + cut_out > 0 {
                log::warn!(
                    "revoked {revoked}: cut {cut_in} incoming + {cut_out} outgoing session(s)"
                );
            }
        });
    }

    /// Rename a device that is ALREADY trusted. This must never be able to
    /// grant trust.
    ///
    /// Before this existed, both frontends renamed an inbound peer by re-sending
    /// `AuthorizeKey` with a new description — so the wire could not tell a
    /// rename from a trust grant, and a console that should only be able to
    /// relabel had, in practice, the ability to authorize.
    fn set_label(&mut self, fp: String, label: String) {
        let Some(fp) = hops_ipc::identity::canonical_fingerprint(&fp) else {
            log::warn!("refusing to relabel {fp:?}: not a valid fingerprint");
            return;
        };
        let known = self.trust.read().expect("lock").is_known(&fp);
        if !known {
            // Refuse, do NOT insert. Inserting here would make this verb a
            // trust grant wearing a different name, which is the whole point of
            // separating them.
            log::warn!(
                "refusing to relabel {fp}: it is not an authorized device. \
                 Renaming cannot grant trust."
            );
            self.notify_frontend(FrontendEvent::Error(
                "That device is not trusted, so it cannot be renamed.".to_string(),
            ));
            return;
        }
        // Sanitisation is the store's, at the door — the old code did it here
        // and nowhere else, so a label arriving by any other route was raw.
        if let Err(e) = self.trust.write().expect("lock").set_label(&fp, &label) {
            log::warn!("refusing to relabel {fp}: {e}");
            return;
        }
        let stored = self
            .trust
            .read()
            .expect("lock")
            .label(&fp)
            .unwrap_or_default();
        self.persist_trust(format!("renaming a device to {}", named(&stored, &fp)));
        self.publish_trust();
    }

    fn remove_authorized_key(&mut self, fp: String) {
        // Canonicalise here too, so the removal finds the record the grant
        // door wrote under any spelling (issue #67).
        let fp = hops_ipc::identity::canonical_fingerprint(&fp)
            .unwrap_or_else(|| fp.trim().to_lowercase());
        // Removing a device forgets it: its lease, its name and every other
        // record of it go, and nothing is kept to undo (#184). It returns only
        // by pairing again in full. A prompt it raised and nobody answered
        // goes too, and so does an approval here still waiting for its
        // number: what its card answered is on the lease, and the approval
        // itself must not outlive it (#220).
        let label = {
            let trust = self.trust.read().expect("lock");
            trust
                .label(&fp)
                .or_else(|| trust.to_pair_again(&fp).map(|p| p.label.clone()))
                .unwrap_or_default()
        };
        self.trust.write().expect("lock").forget(&fp);
        self.pending_attempts.forget(&fp);
        self.approved.remove(&fp);
        log::warn!("removed {label:?} ({fp}): this machine keeps no record of it");
        self.persist_trust(format!("removing {}", named(&label, &fp)));
        // Its links close as they are cut, and the machine at the other end
        // is told it was removed as they do (`transport::REMOVED`).
        self.cut_sessions(&fp);
        // Revoking trust in a fingerprint releases any outbound pin on it, so a
        // client whose receiver re-keyed (e.g. reinstall) can re-learn + re-pin
        // the new identity on its next dial instead of being stranded on the
        // dead fingerprint. See the fail-closed pin in `connect::connect`.
        for h in self.client_manager.clear_pins_matching(&fp) {
            self.broadcast_client(h);
        }
        self.publish_trust();
    }

    /// The machine that proved `fp` on a live link closed it because it
    /// removed this machine (#184), so this machine forgets it too: its
    /// pairing, and every device card pinned to it.
    ///
    /// Safe to accept from a peer because it can only take trust away, and
    /// only its own: the link it came on proved `fp`, and a machine this one
    /// holds no pairing with changes nothing.
    fn forget_machine_that_removed_this_one(&mut self, fp: String) {
        let (known, label) = {
            let trust = self.trust.read().expect("lock");
            (trust.is_known(&fp), trust.label(&fp).unwrap_or_default())
        };
        if !known {
            log::debug!("{fp} said it removed this machine, which holds no pairing with it");
            return;
        }
        let gone = self.client_manager.every_pinned_to(&fp);
        let name = gone
            .first()
            .map(|&h| self.device_name(h))
            .unwrap_or_else(|| named(&label, &fp));
        log::warn!("{name} ({fp}) removed this machine: removing it here too");
        self.trust.write().expect("lock").forget(&fp);
        self.pending_attempts.forget(&fp);
        // Defensive: an approval waiting for its number is a pairing in
        // progress, and a removal from that machine reaches this machine as
        // the pairing ending instead, so this finds nothing to drop today.
        self.approved.remove(&fp);
        self.persist_trust(format!(
            "removing {}, which removed this machine",
            named(&label, &fp)
        ));
        self.cut_sessions(&fp);
        for handle in gone {
            self.remove_client(handle);
        }
        self.save_config();
        self.publish_trust();
        self.notify_frontend(FrontendEvent::Error(format!(
            "{name} removed this machine, so it was removed here too. To use it again, \
             pair the two machines again."
        )));
    }

    /// Turn a pairing's clipboard off, both ways (#182). The store keeps the
    /// choice on the lease, so it is saved, survives a restart, and stays off
    /// when the other direction is approved (#187). A transfer already under
    /// way is checked again when it completes, so it is not applied either.
    fn disable_clipboard(&mut self, fp: String) {
        let Some(fp) = hops_ipc::identity::canonical_fingerprint(&fp) else {
            log::warn!("refusing to turn the clipboard off for {fp:?}: not a fingerprint");
            return;
        };
        // The lock is taken on one line on purpose: the named-door guard scans
        // for that call.
        let changed = self.trust.write().expect("lock").disable_clipboard(&fp);
        match changed {
            None => {
                log::warn!("not turning the clipboard off for {fp}: it is not a paired device");
                self.notify_frontend(FrontendEvent::Error(
                    "That device is not paired, so it has no clipboard to turn off.".to_string(),
                ));
                return;
            }
            // Already off: nothing to save, and every app already shows it.
            Some(false) => {
                log::debug!("the clipboard for {fp} is already off");
                return;
            }
            Some(true) => {}
        }
        let label = self
            .trust
            .read()
            .expect("lock")
            .label(&fp)
            .unwrap_or_default();
        log::info!("clipboard off for {}", named(&label, &fp));
        self.persist_trust(format!(
            "turning the clipboard off for {}",
            named(&label, &fp)
        ));
        self.publish_trust();
    }

    /// What an attempt a transport holds for a machine mid-pairing said
    /// (#167).
    fn handle_pairing_event(&mut self, event: crate::pairing::PairingEvent) {
        use crate::pairing::PairingEvent;
        match event {
            PairingEvent::Number {
                fingerprint,
                addr,
                role,
                number,
                handle,
                attempt,
                theirs,
            } => self.show_pairing_number(fingerprint, addr, role, number, handle, attempt, theirs),
            PairingEvent::PeerConfirmed { fingerprint } => self.settle_pairing(fingerprint),
            PairingEvent::Ended {
                fingerprint,
                why,
                handle,
                attempt,
            } => self.pairing_ended(fingerprint, why, handle, attempt),
        }
    }

    /// Both machines arrived at `number`: put it in front of the person here,
    /// as the number to show or as one of three to pick from (#11).
    #[allow(clippy::too_many_arguments)]
    fn show_pairing_number(
        &mut self,
        fp: String,
        addr: SocketAddr,
        role: crate::pairing::Role,
        number: String,
        handle: Option<ClientHandle>,
        attempt: u64,
        theirs: Option<crate::pairing::Answer>,
    ) {
        use crate::pairing::Role;
        // The add dial stops once the comparison started: it has its own
        // deadline from here, and a number shown never moves to another
        // connection. The approval stays until this attempt finishes or ends.
        if let Some(h) = handle {
            self.adding.remove(&h);
        }
        // Removed or cancelled here since it was approved: nothing to show.
        if !self.trust.read().expect("lock").is_pairing(&fp) {
            log::info!("{fp}: its number arrived after the pairing ended here");
            self.end_ceremony(&fp);
            return;
        }
        let choices = match role {
            Role::Show => Vec::new(),
            Role::Pick => match crate::pairing::choices(&number) {
                Some(choices) => choices,
                None => {
                    log::error!(
                        "no randomness to offer three numbers; ending the pairing with {fp}"
                    );
                    self.end_ceremony(&fp);
                    self.forget_pairing(&fp);
                    self.notify_frontend(FrontendEvent::Error(
                        "Pairing ended: this machine could not draw the random numbers it \
                         offers to pick from, so nothing was trusted."
                            .to_string(),
                    ));
                    return;
                }
            },
        };
        let label = self
            .trust
            .read()
            .expect("lock")
            .label(&fp)
            .unwrap_or_default();
        match role {
            // In the log too: with no app attached, this is where the number is.
            Role::Show => log::info!(
                "pairing with {} at {addr}: the number is {number}. Pick it on that \
                 machine, then confirm it here.",
                named(&label, &fp)
            ),
            Role::Pick => log::info!(
                "pairing with {} at {addr}: pick the number that machine shows",
                named(&label, &fp)
            ),
        }
        // Compared once the person here answered, on a connection whose
        // number both machines then hold: the answer it carried is the other
        // machine's own (#220).
        let ours = crate::pairing::Answer::here(&self.trust.read().expect("lock"), &fp);
        let disagree = ours
            .zip(theirs)
            .filter(|(ours, theirs)| !ours.agrees_with(*theirs));
        let ceremony = Ceremony {
            role,
            attempt,
            number,
            choices,
            addr,
            answered: false,
            disagree,
        };
        let check = ceremony.check();
        self.ceremonies.insert(fp.clone(), ceremony);
        self.notify_frontend(FrontendEvent::PairingCheck {
            fingerprint: fp,
            addr: Some(addr),
            check,
            answered: false,
        });
    }

    /// The person here answered the number: the confirm on the machine
    /// adding, the pick on the one being added (#11). A number other than the
    /// one this machine arrived at ends the attempt.
    fn answer_pairing(&mut self, fp: String, number: String) {
        use crate::pairing::Role;
        let Some(fp) = hops_ipc::identity::canonical_fingerprint(&fp) else {
            log::warn!("not answering a pairing for {fp:?}: not a fingerprint");
            return;
        };
        let Some(c) = self.ceremonies.get_mut(&fp) else {
            self.notify_frontend(FrontendEvent::Error(format!(
                "{}: no pairing with that device is waiting for its number.",
                PAIRING_NOT_FINISHED
            )));
            return;
        };
        if c.answered {
            return;
        }
        if number.trim() != c.number {
            let role = c.role;
            log::warn!("pairing with {fp}: the number given is not the one this machine has");
            self.end_ceremony(&fp);
            let label = self.forget_pairing(&fp).unwrap_or_default();
            let name = named(&label, &fp);
            self.notify_frontend(FrontendEvent::Error(match role {
                Role::Pick => format!(
                    "{}: the number picked is not the one {name} shows, so pairing ended. \
                     Add the device again on both machines to retry.",
                    PAIRING_NOT_FINISHED
                ),
                Role::Show => format!(
                    "{}: the number confirmed is not the one shown for {name}, so pairing \
                     ended. Add the device again to retry.",
                    PAIRING_NOT_FINISHED
                ),
            }));
            return;
        }
        if let Some((ours, theirs)) = c.disagree {
            log::warn!(
                "pairing with {fp}: the two machines' answers let neither control the other"
            );
            self.end_ceremony(&fp);
            let label = self.forget_pairing(&fp).unwrap_or_default();
            self.notify_frontend(FrontendEvent::Error(disagreement_notice(
                &named(&label, &fp),
                ours,
                theirs,
            )));
            return;
        }
        c.answered = true;
        let (addr, check) = (c.addr, c.check());
        log::info!("pairing with {fp}: answered here; waiting for the other machine");
        self.pairings_in.answered(&fp);
        self.pairings_out.answered(&fp);
        self.notify_frontend(FrontendEvent::PairingCheck {
            fingerprint: fp,
            addr: Some(addr),
            check,
            answered: true,
        });
    }

    /// Both machines confirmed: the person here answered, and the other
    /// machine's confirmation then arrived on the connection the number was
    /// compared on. The one door that makes an approval grant (#167).
    fn settle_pairing(&mut self, fp: String) {
        if !self.ceremonies.get(&fp).is_some_and(|c| c.answered) {
            log::warn!("{fp} confirmed a pairing nobody here answered; ending it");
            self.end_ceremony(&fp);
            self.forget_pairing(&fp);
            return;
        }
        // The lock is taken on one line on purpose: the named-door guard
        // scans for that call.
        let confirmed = self.trust.write().expect("lock").confirm(&fp);
        if let Err(e) = confirmed {
            log::warn!("pairing with {fp} could not be confirmed: {e}");
            self.end_ceremony(&fp);
            self.forget_pairing(&fp);
            return;
        }
        let shown = self.ceremonies.remove(&fp);
        let at = shown.as_ref().map(|c| c.addr.ip());
        let dialled_here = shown
            .as_ref()
            .is_some_and(|c| c.role == crate::pairing::Role::Show);
        let approved_at = self.approved.remove(&fp).and_then(|a| a.addr);
        self.pairings_in.settled(&fp);
        self.pairings_out.settled(&fp);
        let label = self
            .trust
            .read()
            .expect("lock")
            .label(&fp)
            .unwrap_or_default();
        log::info!("paired with {}", named(&label, &fp));
        self.persist_trust(format!("pairing with {}", named(&label, &fp)));
        self.publish_trust();
        let we_drive = self.trust.read().expect("lock").we_may_drive(&fp);
        // Devices here for that machine, when the person here chose not to
        // control it (#220): nothing can drive it from here, so dialling it
        // again stops, and the person is told why it stays unconnected.
        let undriven = if we_drive {
            Vec::new()
        } else {
            let pinned = self.client_manager.every_pinned_to(&fp);
            let devices = self
                .adding
                .keys()
                .copied()
                .filter(|&h| {
                    pinned.contains(&h)
                        || approved_at.is_some_and(|a| self.client_manager.targets(h, a))
                })
                .collect::<Vec<_>>();
            for h in &devices {
                self.adding.remove(h);
            }
            devices
        };
        let unreachable = we_drive
            && self.client_manager.every_pinned_to(&fp).is_empty()
            && !self
                .client_manager
                .get_client_states()
                .iter()
                .any(|(_, _, s)| at.is_some_and(|ip| s.ips.contains(&ip)));
        let name = named(&label, &fp);
        self.notify_frontend(FrontendEvent::PairingEnded {
            fingerprint: fp,
            paired: true,
        });
        // This machine may control that one, and has no device to dial it
        // at. The machine that dialled here to pair connects back to be
        // controlled (#15), and appears as a device when it does; one this
        // machine dialled has to be added at its address.
        if unreachable && !dialled_here {
            self.notify_frontend(FrontendEvent::Activity(format!(
                "Paired with {name}. It connects to this machine to be controlled from here, \
                 and appears as a device once it does."
            )));
        } else if unreachable {
            self.notify_frontend(FrontendEvent::Activity(format!(
                "Paired with {name}. To control it from this machine, add it here as a \
                 device at its address."
            )));
        }
        // That machine controls this one: the device here for it dials it
        // to be controlled (#15), rather than it dialling in.
        if !we_drive && (dialled_here || !undriven.is_empty()) {
            self.notify_frontend(FrontendEvent::Activity(format!(
                "Paired with {name}, which controls this machine. This machine connects to \
                 {name} so that it can."
            )));
        }
    }

    /// An attempt ended on its own: closed, out of time, or a peer that
    /// offered no number. The approval here is forgotten, and the person
    /// told what to do.
    fn pairing_ended(
        &mut self,
        fp: String,
        why: crate::pairing::Why,
        handle: Option<ClientHandle>,
        attempt: u64,
    ) {
        // An attempt other than the one whose number is on screen, one that
        // never reached a number included: the pairing goes on there. The
        // one on screen ending ends the pairing, however its connection
        // closed, so one approval shows one number (#220).
        if self
            .ceremonies
            .get(&fp)
            .is_some_and(|c| c.attempt != attempt)
        {
            log::debug!("pairing with {fp}: an attempt not on screen ended ({why:?})");
            return;
        }
        if let Some(h) = handle {
            self.adding.remove(&h);
        }
        let shown = self.ceremonies.remove(&fp);
        let answered_adding = shown
            .as_ref()
            .is_some_and(|c| c.answered && c.role == crate::pairing::Role::Show);
        let disagree = shown.as_ref().and_then(|c| c.disagree);
        if shown.is_some() {
            self.notify_frontend(FrontendEvent::PairingEnded {
                fingerprint: fp.clone(),
                paired: false,
            });
        }
        let Some(label) = self.forget_pairing(&fp) else {
            log::debug!("pairing with {fp} ended ({why:?}) with nothing left to forget");
            return;
        };
        let name = named(&label, &fp);
        log::info!("pairing with {name} ended: {why:?}");
        // Ended there over the answers, most likely: said as that.
        let notice = match disagree {
            Some((ours, theirs)) => disagreement_notice(&name, ours, theirs),
            None => ended_notice(&name, &why, answered_adding),
        };
        self.notify_frontend(FrontendEvent::Error(notice));
    }

    /// "None of these", or a cancel: end the attempt with `fp` and keep
    /// nothing. Only takes away, so it needs no authority.
    fn cancel_pairing(&mut self, fp: String) {
        let Some(fp) = hops_ipc::identity::canonical_fingerprint(&fp) else {
            log::warn!("not cancelling a pairing for {fp:?}: not a fingerprint");
            return;
        };
        self.end_ceremony(&fp);
        if let Some(label) = self.forget_pairing(&fp) {
            let name = named(&label, &fp);
            log::info!("pairing with {name} cancelled here");
            self.notify_frontend(FrontendEvent::Error(format!(
                "Pairing with {name} was cancelled here, so nothing was trusted."
            )));
        }
    }

    /// Close the attempt held for `fp`, if any, and take its number off
    /// screen. Whoever calls this says why.
    fn end_ceremony(&mut self, fp: &str) {
        self.pairings_in.end(fp);
        self.pairings_out.end(fp);
        if self.ceremonies.remove(fp).is_some() {
            self.notify_frontend(FrontendEvent::PairingEnded {
                fingerprint: fp.to_string(),
                paired: false,
            });
        }
    }

    /// Drop the lease an approval here issued for `fp`, if it was never
    /// confirmed on both machines, and save that. Narrows only: a confirmed
    /// pairing is never touched. Its label when one was dropped.
    fn forget_pairing(&mut self, fp: &str) -> Option<String> {
        self.approved.remove(fp);
        let label = self
            .trust
            .read()
            .expect("lock")
            .label(fp)
            .unwrap_or_default();
        // The lock is taken on one line on purpose: the named-door guard
        // scans for that call.
        let forgot = self.trust.write().expect("lock").forget_unconfirmed(fp);
        if !forgot {
            return None;
        }
        self.persist_trust(format!("ending the pairing with {}", named(&label, fp)));
        self.publish_trust();
        Some(label)
    }

    /// Forget approvals whose pairing showed no number within the pairing
    /// window: the other machine never approved, or never dialled. Kept
    /// longer, a number card could appear later at a moment nobody here
    /// chose (#195).
    fn forget_unstarted_pairings(&mut self) {
        let now = Instant::now();
        let stale = self
            .approved
            .iter()
            .filter(|(fp, a)| {
                now.saturating_duration_since(a.at) >= PromptGate::WINDOW
                    && !self.ceremonies.contains_key(*fp)
            })
            .map(|(fp, a)| (fp.clone(), a.knocked))
            .collect::<Vec<_>>();
        for (fp, being_added) in stale {
            let Some(label) = self.forget_pairing(&fp) else {
                continue;
            };
            let name = named(&label, &fp);
            log::info!("pairing with {name} did not start within the pairing window; forgot it");
            // The machine adding says so through its add dial.
            if being_added {
                self.notify_frontend(FrontendEvent::Error(format!(
                    "Pairing with {name} did not start within two minutes of approving it \
                     here, so it was not kept. Add the device again on both machines."
                )));
            }
        }
    }

    /// Turn a pairing's clipboard back on (#182), in the directions the
    /// pairing drives and no others. Saved and published as the off arm is.
    /// The caller has already refused it while a peer drives this machine.
    fn enable_clipboard(&mut self, fp: String) {
        let Some(fp) = hops_ipc::identity::canonical_fingerprint(&fp) else {
            log::warn!("refusing to turn the clipboard on for {fp:?}: not a fingerprint");
            return;
        };
        // The lock is taken on one line on purpose: the named-door guard scans
        // for that call.
        let changed = self.trust.write().expect("lock").enable_clipboard(&fp);
        match changed {
            None => {
                log::warn!("not turning the clipboard on for {fp}: it is not a paired device");
                self.notify_frontend(FrontendEvent::Error(
                    "That device is not paired, so it has no clipboard to turn on.".to_string(),
                ));
                return;
            }
            // Already on: nothing to save, and every app already shows it.
            Some(false) => {
                log::debug!("the clipboard for {fp} is already on");
                return;
            }
            Some(true) => {}
        }
        let label = self
            .trust
            .read()
            .expect("lock")
            .label(&fp)
            .unwrap_or_default();
        log::info!("clipboard on for {}", named(&label, &fp));
        self.persist_trust(format!(
            "turning the clipboard on for {}",
            named(&label, &fp)
        ));
        self.publish_trust();
    }

    /// Tell every frontend what the trust store now grants: who may drive
    /// this machine (derived from live leases only, or a frontend would claim
    /// a machine can drive you when its lease has lapsed), and every pairing,
    /// whichever way control goes, with its name and clipboard. A pairing
    /// this machine only controls is in the second and not the first, and a
    /// frontend lists it from there: it was listed nowhere, so it could not
    /// be removed.
    fn publish_trust(&mut self) {
        let (keys, peers, unconfirmed, to_pair_again) = {
            let trust = self.trust.read().expect("lock");
            let to_pair_again: Vec<(String, String)> = trust
                .every_to_pair_again()
                .map(|(fp, p)| (fp.to_string(), p.label.clone()))
                .collect();
            let peers: Vec<(String, crate::trust::Caps, String)> = trust
                .pairings()
                .into_iter()
                .map(|(fp, caps)| {
                    let label = trust.label(&fp).unwrap_or_default();
                    (fp, caps, label)
                })
                .collect();
            (
                trust.config_cache(),
                peers,
                trust.unconfirmed(),
                to_pair_again,
            )
        };
        let mut peers: HashMap<String, hops_ipc::PeerTrust> = peers
            .into_iter()
            .map(|(fp, caps, label)| {
                let t = hops_ipc::PeerTrust {
                    clipboard_from: caps.contains(crate::trust::Caps::CLIPBOARD_FROM),
                    clipboard_to: caps.contains(crate::trust::Caps::CLIPBOARD_TO),
                    pending: false,
                    label,
                    we_may_drive: caps.contains(crate::trust::Caps::I_MAY_DRIVE),
                    pair_again: false,
                };
                (fp, t)
            })
            .collect();
        // Approved and not yet confirmed on both machines: shown as pairing,
        // granting nothing (#167).
        for fp in unconfirmed {
            peers.insert(
                fp,
                hops_ipc::PeerTrust {
                    pending: true,
                    ..Default::default()
                },
            );
        }
        // Paired with a build before the trust store, and granting nothing
        // until paired again (#231). A pairing under way for one is shown as
        // that pairing.
        for (fp, label) in to_pair_again {
            peers.entry(fp).or_insert(hops_ipc::PeerTrust {
                label,
                pair_again: true,
                ..Default::default()
            });
        }
        self.notify_frontend(FrontendEvent::AuthorizedUpdated(keys));
        self.notify_frontend(FrontendEvent::TrustUpdated(peers));
        // The network list leaves out every paired machine: one paired
        // while add device is open is no longer one to add (#257).
        self.publish_discovered();
    }

    /// Drop what has lapsed, and cut the sessions it was holding open.
    ///
    /// Runs on a timer, which means it can be delayed by a busy thread — the
    /// injection loop yields every few events precisely so it cannot be delayed
    /// indefinitely. It is deliberately not the only enforcement: a lapsed
    /// lease is refused at the point of injection too, where no amount of
    /// flooding can postpone the check.
    ///
    /// No lease lapses in this release (#183), so today the sweep reports
    /// nothing and its work is advancing and persisting the clock floor.
    fn sweep_lapsed_leases(&mut self) {
        let lapsed = {
            let mut trust = self.trust.write().expect("lock");
            trust.sweep(crate::trust::system_seconds())
        };
        if lapsed.is_empty() {
            // Still persist occasionally: the clock floor only advances while
            // the daemon runs, and a floor that never reaches disk is a floor
            // that resets on every restart. A change that failed to save is
            // retried here too, whether or not the floor moved.
            let notice = self.trust_saver.sweep(&self.trust.read().expect("lock"));
            self.tell_trust_saved(notice);
            return;
        }
        for lease in &lapsed {
            log::info!(
                "{}: lease lapsed ({}), cutting the sessions it permitted",
                lease.peer,
                lease.caps
            );
            self.cut_sessions_dir(&lease.peer, lease.caps);
        }
        let ended: Vec<String> = lapsed
            .iter()
            .map(|l| format!("the end of the pairing with {}", named(&l.label, &l.peer)))
            .collect();
        self.persist_trust(ended.join(", "));
        self.publish_trust();
    }

    /// Write the sealed store.
    ///
    /// Deliberately separate from `save_config`: trust must not ride on the
    /// eleven callers of that, which fire for a window move or a position
    /// change. This is called only where trust actually changed.
    ///
    /// A change that does not reach disk is not only logged: it is undone by
    /// the next restart, so the user is told, and the sweep retries it.
    fn persist_trust(&mut self, what: String) {
        let notice = self
            .trust_saver
            .save_change(&self.trust.read().expect("lock"), what);
        self.tell_trust_saved(notice);
    }

    fn tell_trust_saved(&mut self, notice: Option<String>) {
        if let Some(notice) = notice {
            self.notify_frontend(FrontendEvent::Error(notice));
        }
    }

    fn enumerate(&mut self) {
        let clients = self.client_manager.get_client_states();
        self.notify_frontend(FrontendEvent::Enumerate(clients));
    }

    /// Add `device` whole, switched on and dialled, and save it; or, if it
    /// cannot be dialled, add nothing and say why (#32).
    ///
    /// Its first announcement already carries its address, port and edge, so
    /// no frontend ever shows it blank, and no follow-up request has to find
    /// it by handle.
    fn add_device(&mut self, device: hops_ipc::NewDevice) {
        if let Some(why) = device.refusal() {
            log::warn!("no device added: {why}");
            self.notify_frontend(FrontendEvent::Error(format!("Nothing was added. {why}")));
            return;
        }
        let hostname = device
            .hostname
            .map(|h| h.trim().to_owned())
            .filter(|h| !h.is_empty());
        let handle = self.client_manager.add_client();
        self.client_manager.set_config(
            handle,
            hops_ipc::ClientConfig {
                hostname,
                port: device.port,
                pos: device.pos,
                ..Default::default()
            },
        );
        self.client_manager.set_fix_ips(handle, device.fix_ips);
        log::info!("added client {handle}");
        if let Some((c, s)) = self.client_manager.get_state(handle) {
            self.notify_frontend(FrontendEvent::Created(handle, c, s));
        }
        // Adding a device tries it: an inert card that is never dialled
        // looks the same as a broken one.
        self.set_client_active(handle, true);
        self.begin_adding(handle);
        self.save_config();
    }

    fn set_client_active(&mut self, handle: ClientHandle, active: bool) {
        if active {
            self.activate_client(handle);
        } else {
            self.switch_off(handle);
        }
    }

    /// Switch a device off: off means off (#218). No pointer crosses to it,
    /// and the link this machine dialled to it closes. Clipboard to and from
    /// that machine stops on every link, including one it opened to this
    /// machine, because the transports ask
    /// [`ClientManager::switch_allows_clipboard`] for each transfer. Input over
    /// a link it opened stays the pairing's decision, not the switch's.
    ///
    /// Not for the momentary off-and-on that re-creates a device's capture:
    /// that would drop the link for a change of edge.
    fn switch_off(&mut self, handle: ClientHandle) {
        self.deactivate_client(handle);
        // By the link's own record, never the address: a link outlives a
        // change of the device's address, and an address can be another
        // machine's by now. The links dialled for it, and every link to the
        // machine it is pinned to, which a rename or a new address keeps
        // (#99). A dial still out when this runs is closed by the dialler
        // when it lands.
        let pin = self.client_manager.peer_fingerprint(handle);
        let outbound = self.revoke_conn.clone();
        tokio::task::spawn_local(async move {
            let closed = outbound.close_device(handle, pin.as_deref()).await;
            if closed > 0 {
                log::info!("client {handle} switched off: closed {closed} link(s)");
            }
        });
    }

    /// Start dialling a device just switched on from a frontend, if the pairing
    /// window is open and this machine cannot already drive it, so pairing
    /// does not wait for the pointer to cross.
    ///
    /// Only here, not in `activate_client`: starting up, a config reload and a
    /// crossing also activate clients, and none of them is someone adding a
    /// device.
    fn begin_adding(&mut self, handle: ClientHandle) {
        let now = self.pairing_now();
        if self.prompt_gate.remaining(now).is_none() {
            return;
        }
        let paired = self
            .client_manager
            .peer_fingerprint(handle)
            .is_some_and(|fp| self.trust.read().expect("lock").we_may_drive(&fp));
        if paired {
            return;
        }
        log::info!("dialling client {handle} every second while it is paired");
        self.adding.insert(handle, now);
        self.capture.dial(handle);
    }

    /// Dial again every device still being added whose link is down. Stops
    /// for one switched off or removed, one that began comparing a number
    /// (it is removed from `adding` then), one that reached a machine
    /// another device already dials, or one out of time; the last two say
    /// why.
    fn retry_adding(&mut self) {
        let now = self.pairing_now();
        let window_open = self.prompt_gate.remaining(now).is_some();
        let mut gave_up = Vec::new();
        let mut added_before = Vec::new();
        let adding = std::mem::take(&mut self.adding);
        for (handle, started) in adding {
            let state = self.client_manager.get_state(handle).map(|(_, s)| s);
            let on = state.as_ref().is_some_and(|s| s.active);
            if on {
                if let Some(other) = self.client_manager.same_machine_as(handle) {
                    added_before.push((handle, other));
                    continue;
                }
            }
            // A link that looks open may not be: a machine that has not
            // approved this one completes this machine's half of the
            // handshake and refuses it after. So a device stays being added,
            // undialled while its link is up, until the time runs out; its
            // refusal meanwhile is the expected one (#171).
            let verdict = adding_verdict(Adding {
                on,
                linked: self.client_manager.active_addr(handle).is_some(),
                waited: now.saturating_duration_since(started),
                window_open,
                approved_here: self.approved_for(handle),
            });
            match verdict {
                AddVerdict::Dial => {
                    self.adding.insert(handle, started);
                    self.capture.dial(handle);
                }
                AddVerdict::Wait => {
                    self.adding.insert(handle, started);
                }
                AddVerdict::Done => {}
                AddVerdict::GaveUp(why) => gave_up.push((handle, why)),
            }
        }
        for (handle, other) in added_before {
            let (name, other) = (self.device_name(handle), self.device_name(other));
            log::info!("stopped dialling {name}: it is {other}, which is already added");
            self.notify_frontend(FrontendEvent::Error(format!(
                "{name} is the same machine as {other}, which is already added. \
                 Remove {name}."
            )));
        }
        for (handle, why) in gave_up {
            let name = self.device_name(handle);
            log::info!("stopped dialling {name}: pairing did not finish in time");
            self.notify_frontend(FrontendEvent::Error(why.notice(&name)));
        }
    }

    /// Whether this machine approved the machine that answered a dial for
    /// device `handle`, and that pairing waits for the other machine.
    fn approved_for(&self, handle: ClientHandle) -> bool {
        self.approved.values().any(|a| {
            a.addr
                .is_some_and(|addr| self.client_manager.targets(handle, addr))
        })
    }

    /// What the user calls the device at `handle`.
    fn deactivate_client(&mut self, handle: ClientHandle) {
        log::debug!("deactivating client {handle}");
        if self.client_manager.deactivate_client(handle) {
            self.drop_edge(handle);
            self.broadcast_client(handle);
            log::info!("deactivated client {handle}");
        }
    }

    fn activate_client(&mut self, handle: ClientHandle) {
        log::debug!("activating client {handle}");

        /* resolve dns on activate */
        self.resolve(handle);

        /* deactivate potential other client at this position */
        let Some(pos) = self.client_manager.get_pos(handle) else {
            return;
        };

        if let Some(other) = self.client_manager.client_at(pos) {
            if other != handle {
                // Silent eviction was a real trap: the user's FIRST machine
                // stopped working right after they added a second, with its
                // toggle flipping off by itself and no message anywhere.
                let name = self
                    .client_manager
                    .get_hostname(other)
                    .unwrap_or_else(|| format!("device {other}"));
                self.switch_off(other);
                self.notify_frontend(FrontendEvent::Error(format!(
                    "Switched off \"{name}\" — it was using the {pos} edge, \
                     and two devices cannot share one edge."
                )));
            }
        }

        /* activate the client */
        if self.client_manager.activate_client(handle) {
            /* notify frontends; its edge is settled after this event */
            self.broadcast_client(handle);
            log::info!("activated client {handle} ({pos})");
        }
    }

    /// Whether the device at `handle` should have a capture edge while it is
    /// switched on: unless the pairing with the machine it is
    /// ([`crate::connect::Machines::of`]) never let this machine drive that
    /// one (#259).
    ///
    /// Crossing to such a machine could only be refused, and on a machine it
    /// drives, the pointer it moves there reaches that edge on its way back,
    /// where the refusal read as a permission lost. One this machine was let
    /// drive and no longer may keeps its edge, and says so when crossed to.
    /// So does a device that is no known machine, or one not paired yet: a
    /// crossing to it is refused with the notice that it is not paired yet.
    async fn wants_edge(&self, handle: ClientHandle) -> bool {
        self.machines
            .of(handle)
            .await
            .is_none_or(|fp| !self.trust.read().expect("lock").paired_not_to_drive(&fp))
    }

    /// Give every device switched on the capture edge it should have now, at
    /// its position, and take away each one it should not.
    async fn settle_edges(&mut self) {
        #[cfg(test)]
        self.edge_settles.set(self.edge_settles.get() + 1);
        let mut handles = self.client_manager.active_clients();
        handles.extend(self.edges.keys().copied());
        handles.sort_unstable();
        handles.dedup();
        for handle in handles {
            let on = self
                .client_manager
                .get_pos(handle)
                .filter(|_| self.client_manager.is_on(handle));
            let wanted = match on {
                Some(pos) if self.wants_edge(handle).await => Some(pos),
                _ => None,
            };
            self.settle_edge(handle, on.map(|_| wanted));
        }
    }

    /// Settle the edge of the device at `handle` as `settled`: `None` when it
    /// is off or gone, else where its edge is, if it has one.
    fn settle_edge(&mut self, handle: ClientHandle, settled: Option<Option<Position>>) {
        let held = self.edges.get(&handle).copied();
        if held == settled {
            return;
        }
        let had_edge = matches!(held, Some(Some(_)));
        self.drop_edge(handle);
        let Some(edge) = settled else { return };
        match edge {
            Some(pos) => {
                self.capture.create(handle, pos, CaptureType::Default);
                log::debug!("client {handle}: capture edge at {pos}");
            }
            None => log::info!(
                "client {handle}: {}; it is paired to control this machine, and not to be \
                 controlled from it",
                if had_edge {
                    "its edge is removed"
                } else {
                    "no edge"
                }
            ),
        }
        self.edges.insert(handle, edge);
    }

    /// Take away the capture edge of the device at `handle`, if it has one.
    fn drop_edge(&mut self, handle: ClientHandle) {
        if let Some(Some(_)) = self.edges.remove(&handle) {
            self.capture.destroy(handle);
        }
    }

    fn change_port(&mut self, port: u16) {
        if self.port != port {
            self.emulation.request_port_change(port);
        } else {
            self.notify_frontend(FrontendEvent::PortChanged(self.port, None));
        }
    }

    fn remove_client(&mut self, handle: ClientHandle) {
        self.adding.remove(&handle);
        let removed = self.client_manager.remove_client(handle);
        self.drop_edge(handle);
        // Close the device's connection. Nothing can address it once the
        // device is gone, since handles are never reused, but it stays open
        // and still carries clipboard text until something closes it.
        if let Some(addr) = removed.and_then(|(_, s)| s.active_addr) {
            let outbound = self.revoke_conn.clone();
            tokio::task::spawn_local(async move {
                if outbound.close_addr(addr).await {
                    log::info!("client {handle} removed: closed its connection to {addr}");
                }
            });
        }
        self.notify_frontend(FrontendEvent::Deleted(handle));
    }

    /// Whether `handle` is still the device a frontend showed as pinned to
    /// `shown`, before acting on it as `what` (past tense).
    ///
    /// A frontend acts on what it drew some time ago. Refusing a device whose
    /// pin changed since is what keeps a delete, which revokes the pin, from
    /// reaching a machine that was never on that row.
    fn still_as_shown(&mut self, handle: ClientHandle, shown: Option<&str>, what: &str) -> bool {
        let Some((_, state)) = self.client_manager.get_state(handle) else {
            log::warn!("client {handle} was not {what}: no such device");
            self.notify_frontend(FrontendEvent::NoSuchClient(handle));
            return false;
        };
        let canonical = |fp: &str| {
            hops_ipc::identity::canonical_fingerprint(fp)
                .unwrap_or_else(|| fp.trim().to_lowercase())
        };
        if state.peer_fingerprint.as_deref().map(canonical) == shown.map(canonical) {
            return true;
        }
        log::warn!(
            "client {handle} was not {what}: it is pinned to {:?}, and the request \
             was made for {shown:?}",
            state.peer_fingerprint
        );
        self.notify_frontend(FrontendEvent::Error(format!(
            "Nothing was {what}: that device changed since it was shown. Check it and \
             try again."
        )));
        self.broadcast_client(handle);
        false
    }

    fn update_fix_ips(&mut self, handle: ClientHandle, fix_ips: Vec<IpAddr>) {
        self.client_manager.set_fix_ips(handle, fix_ips);
        self.broadcast_client(handle);
    }

    fn update_hostname(&mut self, handle: ClientHandle, hostname: Option<String>) {
        log::info!("hostname changed: {hostname:?}");
        if self.client_manager.set_hostname(handle, hostname.clone()) {
            self.refusal_notices.forget(handle, NOT_RESOLVED);
            self.resolve(handle);
        }
        self.broadcast_client(handle);
    }

    fn update_port(&mut self, handle: ClientHandle, port: u16) {
        self.client_manager.set_port(handle, port);
        self.broadcast_client(handle);
    }

    /// Move the device at `handle` to the `pos` edge. A switched-on device
    /// moved onto an edge another switched-on device uses trades edges with
    /// it, so both keep working (#174): activation would otherwise switch
    /// the other one off, and the arrange canvas moves devices by dropping
    /// them. The other device moves without being touched, so the user is
    /// told, as for a switch-off. A device that changes edge loses its
    /// saved canvas spot, which was on the side it left.
    fn update_pos(&mut self, handle: ClientHandle, pos: Position) {
        let from = self.client_manager.get_pos(handle);
        let holder = self
            .client_manager
            .client_at(pos)
            .filter(|&other| other != handle);
        if from.is_some_and(|from| from != pos) {
            self.client_manager.set_geometry(handle, None);
        }
        // update state in event input emulator & input capture
        if self.client_manager.set_pos(handle, pos) {
            self.deactivate_client(handle);
            if let (Some(other), Some(from)) = (holder, from) {
                if self.client_manager.set_pos(other, from) {
                    self.client_manager.set_geometry(other, None);
                    self.deactivate_client(other);
                    self.activate_client(other);
                    let name = |h: ClientHandle| {
                        self.client_manager
                            .get_hostname(h)
                            .unwrap_or_else(|| format!("device {h}"))
                    };
                    let (moved, mover) = (name(other), name(handle));
                    // A trade is a move that worked, so it is told as activity,
                    // not in the error banner.
                    self.notify_frontend(FrontendEvent::Activity(format!(
                        "Moved \"{moved}\" to the {from} edge — \"{mover}\" now uses \
                         the {pos} edge, and two devices cannot share one edge."
                    )));
                }
                self.broadcast_client(other);
            }
            self.activate_client(handle);
        }
        self.broadcast_client(handle);
    }

    fn update_geometry(&mut self, handle: ClientHandle, geometry: Option<hops_ipc::Geometry>) {
        self.client_manager.set_geometry(handle, geometry);
        self.broadcast_client(handle);
    }

    fn broadcast_client(&mut self, handle: ClientHandle) {
        let event = self
            .client_manager
            .get_state(handle)
            .map(|(c, s)| FrontendEvent::State(handle, c, s))
            .unwrap_or(FrontendEvent::NoSuchClient(handle));
        self.notify_frontend(event);
    }

    /// Run the enter hook of the device at `handle`, if it has one: as a
    /// program with arguments, never through a shell, and never while this
    /// process is elevated. See [`crate::enter_hook`].
    fn spawn_hook_command(&self, handle: ClientHandle) {
        let Some(cmd) = self.client_manager.get_enter_cmd(handle) else {
            return;
        };
        let hook = match enter_hook::invocation(&cmd) {
            Ok(hook) => hook,
            Err(refused) => {
                log::warn!("not running the enter hook: {refused}");
                log::debug!("the refused enter hook: {cmd}");
                return;
            }
        };
        let mut command = Command::new(&hook.program);
        #[cfg(unix)]
        {
            command.args(&hook.args);
        }
        #[cfg(windows)]
        {
            if !hook.rest.is_empty() {
                command.raw_arg(&hook.rest);
            }
        }
        // The program is named at info; the arguments may hold secrets, so the
        // whole command is logged only at debug.
        let program = hook.program.clone();
        tokio::task::spawn_local(async move {
            log::info!("running the enter hook `{program}`");
            log::debug!("the enter hook: {cmd}");
            let mut child = match command.spawn() {
                Ok(c) => c,
                Err(e) => {
                    log::warn!("could not run the enter hook `{program}`: {e}");
                    return;
                }
            };
            match child.wait().await {
                Ok(s) => {
                    if s.success() {
                        log::info!("the enter hook `{program}` exited successfully");
                    } else {
                        log::warn!("the enter hook `{program}` exited with {s}");
                    }
                }
                Err(e) => log::warn!("the enter hook `{program}`: {e}"),
            }
        });
    }
}

#[cfg(test)]
mod ipc_shell_guard {
    //! Guard for #56: **the frontend IPC channel must never reach a shell.**
    //!
    //! `spawn_hook_command` runs a config-supplied command. While a
    //! `FrontendRequest` variant could set that string, reaching the frontend
    //! socket was equivalent to arbitrary command execution — the boundary was
    //! protecting a shell, not a settings pane. `enter_hook` is now config-file
    //! only, so setting it requires write access to the config directory.
    //!
    //! These read our own source because the property is structural: no runtime
    //! test can prove a *future* variant will not be wired to a shell. Both are
    //! mutation-tested — reintroduce the arm and they fail.

    const SERVICE_RS: &str = include_str!("service.rs");
    const IPC_RS: &str = include_str!("../crates/hops-ipc/src/lib.rs");

    /// Body of `handle_frontend_request` — from its signature to the next method
    /// at the same indentation.
    fn dispatch_body() -> &'static str {
        let start = SERVICE_RS
            .find("fn handle_frontend_request")
            .expect("handle_frontend_request must exist; if it was renamed, update this guard");
        let rest = &SERVICE_RS[start..];
        let end = rest[1..]
            .find("\n    fn ")
            .map(|i| i + 1)
            .unwrap_or(rest.len());
        &rest[..end]
    }

    #[test]
    fn ipc_dispatch_cannot_reach_a_shell() {
        let body = dispatch_body();
        for forbidden in ["spawn_hook_command", "Command::new", "process::Command"] {
            assert!(
                !body.contains(forbidden),
                "`{forbidden}` is reachable from handle_frontend_request. A FrontendRequest \
                 must never reach command execution — see issue #56. If a privileged verb is \
                 genuinely needed, update the security model in the SAME change."
            );
        }
    }

    #[test]
    fn no_frontend_request_verb_sets_the_enter_hook() {
        let start = IPC_RS
            .find("pub enum FrontendRequest")
            .expect("FrontendRequest must exist; if it moved, update this guard");
        let rest = &IPC_RS[start..];
        let end = rest.find("\n}").map(|i| i + 2).unwrap_or(rest.len());
        let variants = &rest[..end];
        // Match the variant, not the explanatory comment that references it.
        for line in variants.lines() {
            let code = line.split("//").next().unwrap_or("");
            assert!(
                !code.contains("EnterHook"),
                "FrontendRequest gained an enter-hook verb: `{}`. That string is run \
                 as a command, so this reopens the RCE path closed in #56.",
                line.trim()
            );
        }
    }
}

#[cfg(test)]
mod trust_door_guard {
    //! **Revocation outranks the allowlist at every door, and fingerprints are
    //! canonicalised where they enter.**
    //!
    //! These read our own source because the property is structural: no runtime
    //! test can prove that a *future* call site will remember. Issue #66 existed
    //! precisely because the rule was enforced at two of three doors, and the
    //! one it missed was the one every daemon walks through on every boot.

    /// Non-test source only. These guards mention the very strings they forbid,
    /// so scanning the whole file would make them fail on themselves.
    fn production_source(src: &str) -> String {
        src.split("\n#[cfg(test)]")
            .next()
            .unwrap_or(src)
            .lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n")
    }

    const SERVICE_RS_ALL: &str = include_str!("service.rs");
    const CONFIG_RS_ALL: &str = include_str!("config.rs");

    /// Body of a `fn name(` up to the next item at the same indentation.
    fn body_of<'a>(src: &'a str, sig: &str) -> &'a str {
        let start = src
            .find(sig)
            .unwrap_or_else(|| panic!("{sig} must exist; if it was renamed, update this guard"));
        let rest = &src[start..];
        let end = rest[1..]
            .find("\n    pub fn ")
            .or_else(|| rest[1..].find("\n    fn "))
            .map(|i| i + 1)
            .unwrap_or(rest.len());
        &rest[..end]
    }

    /// Replaces a source scan that forbade `authorized_fingerprints()` anywhere
    /// in this file. Its premise was that reading the raw table skipped the
    /// revocation subtraction — true while the config WAS the trust store. It
    /// no longer is: the table is a cache the daemon writes and never reads as
    /// authority, and the one remaining call is the one-time migration, at the
    /// boundary where the two tables become one.
    ///
    /// The guarantee the scan was protecting still holds and is now checked by
    /// calling the code: a fingerprint in BOTH tables migrates to nothing, not
    /// a grant. That is issue #66, tested rather than grepped.
    /// A well-formed 32-byte fingerprint made of one repeated byte.
    fn fp32(b: u8) -> String {
        (0..32)
            .map(|_| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    #[test]
    fn a_fingerprint_in_both_config_tables_migrates_to_nothing_not_a_grant() {
        use crate::trust::Caps;
        use std::collections::HashMap;

        let fp = fp32(0xaa);
        let mut store = crate::trust::TrustStore::new(&fp32(0x01), 0).expect("ours");
        store.migrate_from_config(
            &HashMap::from([(fp.clone(), "laundered".to_string())]),
            &HashMap::from([(
                fp.clone(),
                hops_ipc::RevokedEntry {
                    label: "removed".to_string(),
                    revoked_at: 1_000,
                },
            )]),
            2_000,
        );

        assert_eq!(
            store.capabilities(&fp),
            Caps::NONE,
            "a fingerprint listed as BOTH authorized and revoked must carry no \
             capability — copy-pasting a key back into the allowlist is how a \
             removed device came back after a reboot"
        );
        assert!(
            !store.is_known(&fp) && store.to_pair_again(&fp).is_none(),
            "and nothing is recorded for it: removal forgets (#184)"
        );
    }

    #[test]
    fn effective_allowlist_is_the_only_reader_of_the_raw_allowlist() {
        let calls = production_source(CONFIG_RS_ALL)
            .matches("self.authorized_fingerprints()")
            .count();
        assert_eq!(
            calls, 1,
            "exactly one caller of the raw allowlist is allowed, and it must be \
             effective_allowlist(). Found {calls}."
        );
        assert!(
            body_of(
                &production_source(CONFIG_RS_ALL),
                "pub fn effective_allowlist("
            )
            .contains("self.authorized_fingerprints()"),
            "the one caller must be effective_allowlist()"
        );
    }

    #[test]
    fn both_fingerprint_tables_are_lowercased_on_read() {
        // Normalising only ONE of the two tables is the whole of issue #67:
        // they are compared against each other, so they must agree on form.
        let src = production_source(CONFIG_RS_ALL);
        for reader in [
            "pub fn authorized_fingerprints(",
            "pub fn revoked_fingerprints(",
        ] {
            assert!(
                body_of(&src, reader).contains("to_lowercase()"),
                "{reader} must lowercase its keys. When only the authorized table did, a \
                 removed fingerprint re-added in uppercase was missed by the migration \
                 and then folded back to canonical form on the next read — issue #67."
            );
        }
    }

    #[test]
    fn both_trust_doors_canonicalise_the_fingerprint() {
        for door in ["fn add_authorized_key(", "fn remove_authorized_key("] {
            assert!(
                body_of(&production_source(SERVICE_RS_ALL), door).contains("canonical_fingerprint"),
                "{door} must canonicalise before touching the trust maps. An uppercased \
                 spelling of a fingerprint was written as a second record, and folded \
                 back to canonical form on the next config read — issue #67."
            );
        }
    }
}

#[cfg(test)]
mod set_label_cannot_grant {
    //! Renaming a device must never be a way to trust one.
    //!
    //! Both frontends used to rename an inbound peer by re-sending
    //! `AuthorizeKey` with a new description, so on the wire a rename and a
    //! trust grant were the same request. A console that should only be able to
    //! relabel had, in practice, the ability to authorize — which is the shape
    //! Layer 1 of `CONSENT-ARCHITECTURE.md` exists to remove.

    /// Non-test source only: these guards name the very calls they forbid.
    fn production(src: &str) -> String {
        src.split("\n#[cfg(test)]")
            .next()
            .unwrap_or(src)
            .lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn body_of(src: &str, sig: &str) -> String {
        let start = src
            .find(sig)
            .unwrap_or_else(|| panic!("{sig} must exist; if it was renamed, update this guard"));
        let rest = &src[start..];
        let end = rest[1..]
            .find("\n    fn ")
            .or_else(|| rest[1..].find("\n    pub fn "))
            .map(|i| i + 1)
            .unwrap_or(rest.len());
        rest[..end].to_string()
    }

    /// Replaces a source scan that looked for `contains_key` before `.insert(`
    /// in this function's text. It could not tell a rename from a regression,
    /// and a rename is exactly what happened. The guarantee is unchanged and is
    /// now checked by calling the store: renaming is not a way to authorize.
    #[test]
    fn renaming_an_unknown_device_grants_it_nothing() {
        use crate::trust::{Caps, TrustStore};

        let ours = (0..32)
            .map(|_| "01".to_string())
            .collect::<Vec<_>>()
            .join(":");
        let stranger = (0..32)
            .map(|_| "22".to_string())
            .collect::<Vec<_>>()
            .join(":");
        let mut store = TrustStore::new(&ours, 0).expect("ours");

        assert!(
            store.set_label(&stranger, "mine now").is_err(),
            "relabelling a device that holds no lease must be REFUSED, not \
             treated as a grant wearing a different name"
        );
        assert_eq!(
            store.capabilities(&stranger),
            Caps::NONE,
            "and it must still permit nothing afterwards"
        );
    }

    #[test]
    fn set_label_refuses_an_unknown_fingerprint_rather_than_inserting_it() {
        let src = production(include_str!("service.rs"));
        let body = body_of(&src, "fn set_label(");
        assert!(
            body.contains("return"),
            "the unknown-fingerprint path must return, not fall through"
        );
    }

    #[test]
    fn renaming_in_the_frontends_no_longer_sends_authorize_key() {
        for (name, src) in [
            (
                "hops-slint",
                production(include_str!("../crates/hops-slint/src/lib.rs")),
            ),
            (
                "hops-tui",
                production(include_str!("../crates/hops-tui/src/lib.rs")),
            ),
        ] {
            // AuthorizeKey may still appear — approving a NEW device is a genuine
            // trust grant. What must not appear is a rename path that uses it.
            assert!(
                src.contains("SetLabel"),
                "{name} must have a rename path that is not a trust grant"
            );
        }
    }
}

#[cfg(test)]
mod one_trust_write_site {
    //! Only the named trust doors may write the allowlist.
    //!
    //! Layer 1 of `CONSENT-ARCHITECTURE.md` asks for exactly one place that
    //! mutates trust. This guards the property before the refactor that makes it
    //! structural, because the property is what matters and a fifth writer added
    //! next month is the actual risk.
    //!
    //! It is not hypothetical. #105's guard — written to enforce "one allowlist
    //! READER" — failed on its first run against a third reader nobody had
    //! counted (`drop_untrusted_pins` taking the raw allowlist at startup),
    //! after two reviews had already missed it.

    /// Non-test source with comments stripped: this guard names what it forbids.
    fn production() -> String {
        include_str!("service.rs")
            .split("\n#[cfg(test)]")
            .next()
            .unwrap_or_default()
            .lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Which `fn` encloses a given byte offset.
    fn enclosing_fn(src: &str, at: usize) -> String {
        src[..at]
            .rmatch_indices("fn ")
            .map(|(i, _)| {
                let rest = &src[i..];
                rest[..rest.find('(').unwrap_or(rest.len())]
                    .trim()
                    .to_string()
            })
            .next()
            .unwrap_or_else(|| "<top level>".to_string())
    }

    /// The doors that are ALLOWED to mutate trust. Adding to this list is a
    /// deliberate act; arriving here by accident is what the guard prevents.
    const DOORS: &[&str] = &[
        "fn add_authorized_key",    // grant
        "fn remove_authorized_key", // removal: forgets the device
        "fn set_label",             // rename, refuses unknown fingerprints
        "fn handle_config_change",  // reload: the config file is a door too
        "fn new",                   // startup load
        "fn disable_clipboard",     // narrows one lease's clipboard, never widens
        "fn settle_pairing",        // both machines confirmed the number (#167)
        "fn forget_pairing",        // drops an approval never confirmed; narrows
        "fn enable_clipboard",      // widens one lease's clipboard to its drive bits
    ];

    #[test]
    fn nothing_outside_the_named_doors_writes_the_allowlist() {
        let src = production();
        let mut offenders = vec![];
        for (at, _) in src.match_indices("authorized_keys.write()") {
            let f = enclosing_fn(&src, at);
            if !DOORS.iter().any(|d| f.starts_with(d)) {
                offenders.push(f);
            }
        }
        assert!(
            offenders.is_empty(),
            "these write the allowlist and are not a named trust door: {offenders:?}. \
             Trust must change in one place — see CONSENT-ARCHITECTURE.md Layer 1. If a \
             new door is genuinely needed, add it to DOORS in the same commit and say why."
        );
    }

    #[test]
    fn the_door_list_still_matches_reality() {
        // A door that no longer exists means the guard has quietly stopped
        // covering something, which is worse than not having it.
        let src = production();
        for d in DOORS {
            assert!(
                src.contains(d),
                "{d} is listed as a trust door but no longer exists — the guard is \
                 now covering less than it claims"
            );
        }
    }
}

#[cfg(test)]
mod trust_reaches_every_app_whole {
    //! What the trust store grants reaches the apps as two events that
    //! `publish_trust` sends together: who may drive this machine, and each
    //! pairing's clipboard (#187). A site that sends the
    //! first alone leaves every app showing the clipboard from before the
    //! change, and offering a switch for a clipboard that is already off.
    //!
    //! A source guard because the property is about every site, the next one
    //! included. The approval and the switch are also watched running, in
    //! `tests/pending_prompts.rs` (T7) and `tests/clipboard_off.rs`.

    /// Non-test source with comments stripped: this guard names what it
    /// forbids.
    fn production() -> String {
        include_str!("service.rs")
            .split("\n#[cfg(test)]")
            .next()
            .unwrap_or_default()
            .lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Which `fn` encloses a given byte offset.
    fn enclosing_fn(src: &str, at: usize) -> String {
        src[..at]
            .rmatch_indices("fn ")
            .map(|(i, _)| {
                let rest = &src[i..];
                rest[..rest.find('(').unwrap_or(rest.len())]
                    .trim()
                    .to_string()
            })
            .next()
            .unwrap_or_else(|| "<top level>".to_string())
    }

    // LEDGER E2A-14 | class S | source text: every trust event in service.rs is sent from publish_trust
    #[test]
    fn only_publish_trust_sends_the_trust_events() {
        let src = production();
        for event in ["AuthorizedUpdated(", "TrustUpdated("] {
            let senders: Vec<String> = src
                .match_indices(event)
                .map(|(at, _)| enclosing_fn(&src, at))
                .collect();
            assert_eq!(
                senders,
                ["fn publish_trust"],
                "{event} is sent from {senders:?}. Call publish_trust() instead: it \
                 sends the clipboard with it, and without that every app keeps \
                 showing the clipboard from before the change"
            );
        }
    }
}

#[cfg(test)]
mod attempt_origin_guard {
    //! Both `raise_connection_attempt` call sites must declare where the attempt
    //! came from, and they must not declare the same thing.
    //!
    //! #61: a console holding the IPC token can run `Create` →
    //! `UpdateFixIps(attacker_ip)` → `Activate` and make the daemon dial an
    //! address it chose. The receiver answers, its fingerprint is not on our
    //! allowlist, and the daemon raises a *genuine* approval prompt — for a key
    //! the attacker picked, at a moment the attacker picked. The prompt is real;
    //! what is forged is its provenance.
    //!
    //! We cannot prove where a keystroke came from. We can prove where a prompt
    //! came from, because hops itself caused it — it is a property of our own
    //! state machine. This guard keeps that property from being erased by a
    //! later refactor that "simplifies" the two sites back into one.

    /// Only the code *above* the test modules. Scanning our own text would
    /// otherwise match the string literals in these very assertions.
    fn src() -> &'static str {
        before_tests(include_str!("service.rs"))
    }

    /// Split at the first test module.
    ///
    /// Must not assume LF. `include_str!` preserves whatever the checkout has,
    /// and git on Windows checks out CRLF — so a marker ending in `\n` matches a
    /// `\r` there and never fires. This guard shipped with exactly that bug and
    /// only Windows CI caught it: the split silently returned the WHOLE file,
    /// the guard scanned its own assertions, and it failed on its own string
    /// literal. `before_tests_survives_crlf` is the local version of that
    /// Windows run.
    fn before_tests(full: &str) -> &str {
        full.split("\n#[cfg(test)]").next().unwrap_or(full)
    }

    #[test]
    fn before_tests_survives_crlf() {
        let lf = "fn real() {}\n#[cfg(test)]\nmod t { fn fake() {} }";
        let crlf = "fn real() {}\r\n#[cfg(test)]\r\nmod t { fn fake() {} }";
        for (name, s) in [("lf", lf), ("crlf", crlf)] {
            assert!(
                !before_tests(s).contains("fake"),
                "{name}: test-module source leaked into the scanned region, so every \
                 guard built on this silently scans its own assertions"
            );
            assert!(
                before_tests(s).contains("real"),
                "{name}: real source was cut"
            );
        }
    }

    /// The lines that actually CALL it — not the definition, not prose.
    fn raise_sites() -> Vec<&'static str> {
        src()
            .lines()
            .map(str::trim)
            .filter(|l| l.contains("self.raise_connection_attempt("))
            .collect()
    }

    /// Every call must pass an origin — no defaulting, no inference downstream.
    #[test]
    fn every_raise_site_names_its_origin() {
        let calls = raise_sites();
        assert!(
            !calls.is_empty(),
            "the raise sites vanished — this guard is now testing nothing"
        );
        for c in &calls {
            assert!(
                c.contains("AttemptOrigin::"),
                "a ConnectionAttempt is raised without saying where it came from: {c:?}. \
                 An attacker-summoned dial would then be indistinguishable from a peer \
                 knocking (#61)."
            );
        }
    }

    /// And the two must stay distinguishable. One `Inbound`, one `OutboundDial`:
    /// collapsing them is precisely the defect.
    ///
    /// Count what the CALL SITES pass, not how often the variants are named.
    /// Two earlier versions of this were wrong in opposite directions: keying on
    /// a trailing `)` broke when `addr` became an argument, and then counting
    /// bare mentions silently stopped catching anything, because
    /// `if origin == AttemptOrigin::OutboundDial` inside this very function
    /// survives the mutation and keeps the count at one.
    #[test]
    fn the_two_provenances_are_still_distinct() {
        let passed: Vec<&str> = raise_sites()
            .into_iter()
            .filter_map(|l| {
                l.split("AttemptOrigin::")
                    .nth(1)
                    .map(|rest| rest.trim_end_matches(|c: char| !c.is_alphanumeric()))
                    .map(|v| {
                        if v.starts_with("Inbound") {
                            "Inbound"
                        } else {
                            "OutboundDial"
                        }
                    })
            })
            .collect();
        assert!(
            passed.contains(&"Inbound") && passed.contains(&"OutboundDial"),
            "the raise sites pass {passed:?}. Both provenances must still be raised: \
             if they all pass the same one, a prompt our own dial summoned is \
             indistinguishable from a peer knocking — the #61 defect."
        );
    }
}

#[cfg(test)]
mod discovery_state_on_attach {
    //! A frontend must learn discovery is running the moment it attaches.
    //!
    //! `publish_discovered` was reachable only from `handle_discovery_event`,
    //! so the frontend heard nothing until a peer was FOUND. On a machine that
    //! discovers nothing — mDNS filtered, or the only peer already paired and
    //! therefore filtered out of the list — `discovery_active` stayed false and
    //! the network section never rendered.
    //!
    //! Reported from the rig as "wtf? it looks like a gui bug to me", with a
    //! screenshot showing no section at all while the daemon log said
    //! `announcing this machine on the local network`. Both were true: the
    //! daemon was looking and had never said so.
    //!
    //! #141 fixed the RENDERING of that state and left the PUBLISHING of it
    //! unfixed, which is why a guard on the UI alone passed.

    fn production() -> &'static str {
        const FULL: &str = include_str!("service.rs");
        FULL.split("\n#[cfg(test)]").next().unwrap_or(FULL)
    }

    fn body_of(src: &str, sig: &str) -> String {
        let at = src
            .find(sig)
            .unwrap_or_else(|| panic!("{sig} must exist; if renamed, update this guard"));
        let rest = &src[at..];
        let end = rest[1..]
            .find("\n    fn ")
            .map(|i| i + 1)
            .unwrap_or(rest.len());
        rest[..end]
            .lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn sync_frontend_publishes_the_discovery_state() {
        let src = production();
        assert!(
            body_of(src, "fn sync_frontend(").contains("publish_discovered()"),
            "a frontend that attaches must be told whether discovery is running. \
             Without it, `discovery_active` stays false on any machine that has \
             not FOUND something, and the network section never appears — the \
             feature is then indistinguishable from a bug, which is what it \
             looked like on the rig."
        );
    }

    /// And the event path must still publish, or the list stops updating.
    #[test]
    fn the_event_path_still_publishes_too() {
        let src = production();
        assert!(
            body_of(src, "fn handle_discovery_event(").contains("publish_discovered()"),
            "found/lost events must still republish, or the list freezes at \
             whatever attach-time reported"
        );
    }
}

#[cfg(test)]
mod a_second_daemon_leaves_the_running_daemons_files_alone {
    //! **Decided 2026-09-16 (#159):** at most one daemon. The front door checks
    //! that none answers before starting one, but a login service, a second
    //! launch, or a start already under way can still bring up a second. That
    //! one must stop at the IPC endpoint, before it reads or writes the config,
    //! or the identity key and trust store the config points it at, which the
    //! running daemon holds in memory.

    use super::{Service, ServiceError, claim_then_read_config};
    use crate::config::ConfigError;
    use hops_ipc::{DaemonEndpoint, IpcListenerCreationError};
    use std::cell::Cell;

    /// A scratch directory, short enough for a socket path in it (`sun_path`).
    fn scratch(tag: &str) -> std::path::PathBuf {
        #[cfg(unix)]
        let dir = std::path::PathBuf::from(format!("/tmp/h-svc-{tag}-{}", std::process::id()));
        #[cfg(windows)]
        let dir = std::env::temp_dir().join(format!("h-svc-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        dir
    }

    /// Stops the start where the config would be read, so no real config,
    /// key or trust store is involved.
    fn stop_here() -> ConfigError {
        ConfigError::Io(std::io::Error::other("the test stops the start here"))
    }

    // LEDGER T9 | class B | 1 error + 6 whether the injected config loader ran
    #[tokio::test]
    async fn a_daemon_that_finds_the_endpoint_taken_never_reads_the_config() {
        // The claim fails before the token is read, so nothing here reaches
        // the user's config directory.
        let dir = scratch("taken");
        #[cfg(unix)]
        let (running, endpoint) = {
            let path = dir.join("s.sock");
            let running = std::os::unix::net::UnixListener::bind(&path).expect("a unix listener");
            (running, DaemonEndpoint::Unix(path))
        };
        // On Windows the daemon listens only on a pipe, and a pipe held by a
        // process of this user, as this one is, is a daemon already running.
        #[cfg(windows)]
        let (running, endpoint) = {
            let name = format!(r"\\.\pipe\hops-test-taken-{}", std::process::id());
            let running = tokio::net::windows::named_pipe::ServerOptions::new()
                .first_pipe_instance(true)
                .create(&name)
                .expect("a pipe of this user");
            (running, DaemonEndpoint::Pipe(name))
        };

        let read_config = Cell::new(false);
        let got = Service::start(&endpoint, || {
            read_config.set(true);
            Err(stop_here())
        })
        .await;
        let refused = matches!(
            got,
            Err(ServiceError::IpcListen(
                IpcListenerCreationError::AlreadyRunning
            ))
        );
        drop(running);
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            (refused, read_config.get()),
            (true, false),
            "(refused as already running, read the config). A daemon started \
             beside a running one must stop before the config: on a first run it \
             would otherwise write one over the running daemon's, and go on to \
             the identity key and trust store the config names."
        );
    }

    // LEDGER T22 | class B | 6 state seen by the injected config loader, 1 return value
    #[tokio::test]
    async fn the_config_is_read_only_once_the_endpoint_is_claimed() {
        // A stand-in for the claim: the real one mints the IPC token in the
        // user's config directory once it holds the endpoint.
        let claimed = Cell::new(false);
        let claim = async {
            tokio::task::yield_now().await;
            claimed.set(true);
            Ok::<_, IpcListenerCreationError>("the claim")
        };
        let claimed_when_read = Cell::new(None);
        let got = claim_then_read_config(claim, || {
            claimed_when_read.set(Some(claimed.get()));
            Ok("the config")
        })
        .await;

        assert_eq!(
            (claimed_when_read.get(), got.ok()),
            (Some(true), Some(("the claim", "the config"))),
            "(the claim was held when the config was read, both came back). \
             Reading the config before the claim lets two daemons starting \
             together both write a default config, and a second daemon that \
             fails on the config exits 1, which launchd restarts every ten \
             seconds, instead of stopping as already running."
        );

        let read = Cell::new(false);
        let refused = claim_then_read_config(
            async { Err::<(), _>(IpcListenerCreationError::AlreadyRunning) },
            || {
                read.set(true);
                Ok(())
            },
        )
        .await;
        assert_eq!(
            (
                matches!(
                    refused,
                    Err(ServiceError::IpcListen(
                        IpcListenerCreationError::AlreadyRunning
                    ))
                ),
                read.get()
            ),
            (true, false),
            "(refused as already running, read the config) for a claim refused"
        );
    }
}

#[cfg(all(test, unix))]
mod a_permission_granted_while_it_runs;

#[cfg(all(test, unix))]
mod a_mac_missing_a_permission;

#[cfg(all(test, unix))]
mod only_the_user_opens_the_tap_gate;

#[cfg(all(test, unix))]
mod a_refused_crossing;

#[cfg(all(test, unix))]
mod a_removal_in_the_config_file;

#[cfg(all(test, unix))]
mod refusals_and_bounds;

#[cfg(all(test, unix))]
mod removal_reaches_the_other_machine;

#[cfg(all(test, unix))]
mod adding_a_device;

#[cfg(all(test, unix))]
mod dialled_by_the_controlled_machine;

#[cfg(all(test, unix))]
mod each_controls_the_other;

#[cfg(all(test, unix))]
mod kept_awake;

#[cfg(all(test, unix))]
mod a_move_onto_a_taken_edge;

#[cfg(all(test, unix))]
mod a_machine_that_only_drives_this_one;

#[cfg(all(test, unix))]
mod an_older_hops_dialling_in;

#[cfg(all(test, unix, any(feature = "tui", feature = "slint")))]
mod every_pairing_is_listed;

#[cfg(all(test, unix, any(feature = "tui", feature = "slint")))]
mod what_a_controlled_machine_shows;

#[cfg(all(test, unix, any(feature = "tui", feature = "slint")))]
mod upgraded_from_v0_12;

/// The whole daemon in this process, for a test that drives it the way a
/// frontend and a peer do.
#[cfg(all(test, unix))]
pub(crate) mod in_process;

#[cfg(all(test, unix))]
mod the_app_cannot_approve_a_prompt_after_its_window_closed {
    //! The approval the app sends is honoured only while the pairing window
    //! that admitted the prompt is still open (#107). The grant door used to
    //! take any held prompt, so one kept past its window could be approved
    //! at any later moment by anything holding the IPC token.
    use super::in_process::{Daemon, compare_number, prompt_from, until_paired};
    use crate::prompt_gate::PromptGate;
    use crate::test_harness::{machine, run_local};
    use crate::trust::Caps;
    use hops_ipc::{FrontendEvent, FrontendRequest};
    use input_emulation::recording::Recording;

    fn refusals(events: &[FrontendEvent]) -> Vec<&str> {
        events
            .iter()
            .filter_map(|e| match e {
                FrontendEvent::Error(text) if text.starts_with(hops_ipc::GRANT_REFUSED) => {
                    Some(text.as_str())
                }
                _ => None,
            })
            .collect()
    }

    // LEDGER EN-4 | class B | 3 process-in-test + 1 struct state: AuthorizeKey over the daemon's IPC socket, peers knocking over loopback QUIC, the daemon's trust store
    #[test]
    fn approving_a_prompt_after_its_pairing_window_closed_pairs_nothing() {
        run_local(async {
            let (early, late) = (machine(), machine());
            let recording = Recording::new();
            let daemon = Daemon::start("expire", "", recording.backend()).await;
            let (ours, port, trust, ipc, clock) = (
                daemon.fingerprint(),
                daemon.port(),
                daemon.trust(),
                daemon.ipc(),
                daemon.pairing_clock(),
            );
            let (early_fp, late_fp) = (early.fingerprint.clone(), late.fingerprint.clone());
            daemon
                .run_while(async {
                    use FrontendRequest as R;
                    let mut app = ipc.connect().await;
                    app.exchange(&[R::OpenPairing]).await;
                    prompt_from(&mut app, &early, port, &ours).await;
                    prompt_from(&mut app, &late, port, &ours).await;

                    // Inside the window, on the moved clock: approved, and
                    // paired once both machines confirm the number (#167).
                    clock.advance(PromptGate::WINDOW / 2);
                    app.exchange(&[crate::test_harness::approval(
                        "early",
                        &early_fp,
                        hops_ipc::Controller::ThatMachine,
                    )])
                    .await;
                    let comparing = compare_number(&mut app, &early, port, &ours).await;
                    app.exchange(&[R::ConfirmPairing {
                        fingerprint: early_fp.clone(),
                        number: comparing.number.clone(),
                    }])
                    .await;
                    until_paired(&trust, &early_fp).await;
                    assert_eq!(
                        trust
                            .read()
                            .expect("lock")
                            .pairings()
                            .into_iter()
                            .find(|(fp, _)| *fp == early_fp)
                            .map(|(_, caps)| caps),
                        Some(Caps::INBOUND),
                        "approving a prompt while its pairing window was open did not \
                         pair the machine that knocked"
                    );

                    // Past it: refused. Opening add device again is left to
                    // the unit test in `pending`: here a ping still in flight
                    // from the knock would be a new request in the new window,
                    // which may rightly be approved.
                    clock.advance(PromptGate::WINDOW);
                    let events = app
                        .exchange(&[crate::test_harness::approval(
                            "late",
                            &late_fp,
                            hops_ipc::Controller::ThatMachine,
                        )])
                        .await;
                    assert!(
                        !trust.read().expect("lock").is_known(&late_fp),
                        "a prompt was approved after the pairing window that admitted \
                         it had closed. The window is what makes a prompt answerable: \
                         one kept past it can be approved at any later moment by \
                         anything that can send the approval."
                    );
                    let refused = refusals(&events);
                    assert!(
                        refused.len() == 1
                            && refused[0].contains("no pairing request")
                            && refused[0].contains("pairing window"),
                        "an approval after the window closed must be refused, saying no \
                         request is waiting and why; the app was told {refused:?}"
                    );
                })
                .await;
        });
    }
}

#[cfg(test)]
mod pairing_notices {
    //! What the machine adding another says when a pairing does not finish,
    //! and when the other machine cannot compare a number (#167, #195).

    use super::*;
    use std::time::Duration;

    fn adding(waited: Duration, approved_here: bool) -> Adding {
        Adding {
            on: true,
            linked: false,
            waited,
            window_open: true,
            approved_here,
        }
    }

    // LEDGER G-8 | class B | 1 return value: service::adding_verdict, GaveUp::notice
    /// An add the other machine never approves says so when the add dial
    /// gives up, also once this machine approved its side and the pairing
    /// waits: the notice then names the machine that did not approve.
    #[test]
    fn an_add_the_other_machine_never_approves_says_so() {
        let late = PromptGate::WINDOW + Duration::from_secs(1);
        assert_eq!(
            adding_verdict(adding(Duration::from_secs(5), true)),
            AddVerdict::Dial,
            "an approval here stopped the add dial before the other machine answered"
        );
        for approved_here in [false, true] {
            let verdict = adding_verdict(adding(late, approved_here));
            let AddVerdict::GaveUp(why) = verdict else {
                panic!(
                    "an add nobody finished ended without a word \
                     (approved here: {approved_here}): {verdict:?}"
                );
            };
            let notice = why.notice("desk mac");
            assert!(notice.contains("desk mac"), "{notice}");
            if approved_here {
                assert!(
                    notice.contains("never approved this one"),
                    "the notice does not say which machine did not approve: {notice}"
                );
            }
        }
        assert_eq!(
            adding_verdict(Adding {
                linked: true,
                ..adding(late, true)
            }),
            AddVerdict::Done,
            "a device that connected was told pairing failed"
        );
        // A link up before the time runs out may yet be refused by a machine
        // that has not approved this one: kept, and not dialled again (#171).
        assert_eq!(
            adding_verdict(Adding {
                linked: true,
                ..adding(Duration::from_secs(5), false)
            }),
            AddVerdict::Wait,
            "a device whose link came up stopped being added before its time ran out"
        );
    }

    // LEDGER G-15b | class B | 1 return value: service::ended_notice
    /// A machine that offers no number is named as an older build or one
    /// that already trusts this machine, with what to do about each.
    #[test]
    fn a_peer_that_cannot_compare_is_told_apart_from_a_failure() {
        let notice = ended_notice("\"desk mac\"", &crate::pairing::Why::NoComparison, false);
        assert!(
            notice.contains("version of hops from before pairing numbers")
                && notice.contains("already trusts this machine")
                && notice.contains("update hops there"),
            "{notice}"
        );
        let stranded = ended_notice("\"desk mac\"", &crate::pairing::Why::Closed, true);
        assert!(
            stranded.contains("remove it there"),
            "a machine whose answer may have been lost is not told how to clean up: \
             {stranded}"
        );
    }
}

#[cfg(all(test, unix))]
mod an_approval_before_its_number;

#[cfg(all(test, unix))]
mod asked_at_pairing;

#[cfg(all(test, unix))]
mod a_wrong_pairing_answer_is_not_a_refused_grant {
    //! A pairing's own notices, for a confirmation with no pairing waiting
    //! or a wrong number, are not refusals of a grant. They go to every
    //! frontend, and `hops cli authorize-key` reads a notice beginning with
    //! GRANT_REFUSED as its own approval refused: a wrong pick in the app,
    //! landing while the CLI approved another machine, made that approval
    //! report failure.
    use super::in_process::{Daemon, compare_number, prompt_from};
    use crate::test_harness::{machine, run_local};
    use hops_ipc::{FrontendEvent, FrontendRequest};
    use input_emulation::recording::Recording;

    // LEDGER GR-1 | class B | 3 process-in-test: ConfirmPairing over the daemon's IPC socket, a peer knocking over loopback QUIC
    #[test]
    fn a_confirmation_with_nothing_waiting_or_the_wrong_number_is_not_a_grant_refusal() {
        run_local(async {
            let stranger = machine();
            let recording = Recording::new();
            let daemon = Daemon::start("wrongpick", "", recording.backend()).await;
            let (ours, port, ipc) = (daemon.fingerprint(), daemon.port(), daemon.ipc());
            let fp = stranger.fingerprint.clone();
            daemon
                .run_while(async {
                    use FrontendRequest as R;
                    let mut app = ipc.connect().await;
                    let mut said = app
                        .exchange(&[R::ConfirmPairing {
                            fingerprint: fp.clone(),
                            number: "000000".into(),
                        }])
                        .await;
                    app.exchange(&[R::OpenPairing]).await;
                    prompt_from(&mut app, &stranger, port, &ours).await;
                    app.exchange(&[crate::test_harness::approval(
                        "desk",
                        &fp,
                        hops_ipc::Controller::ThatMachine,
                    )])
                    .await;
                    let comparing = compare_number(&mut app, &stranger, port, &ours).await;
                    let wrong = if comparing.number == "000000" {
                        "000001"
                    } else {
                        "000000"
                    };
                    said.extend(
                        app.exchange(&[R::ConfirmPairing {
                            fingerprint: fp.clone(),
                            number: wrong.into(),
                        }])
                        .await,
                    );
                    let errors: Vec<&str> = said
                        .iter()
                        .filter_map(|e| match e {
                            FrontendEvent::Error(text) => Some(text.as_str()),
                            _ => None,
                        })
                        .collect();
                    assert_eq!(
                        errors.len(),
                        2,
                        "expected a notice for each answer that finished nothing: {errors:?}"
                    );
                    for text in errors {
                        assert!(
                            !text.starts_with(hops_ipc::GRANT_REFUSED)
                                && text.starts_with(super::PAIRING_NOT_FINISHED),
                            "a pairing's own notice reads as a refused grant to the CLI: {text:?}"
                        );
                    }
                })
                .await;
        });
    }
}

#[cfg(test)]
mod a_pin_outlives_its_lease {
    //! `drop_untrusted_pins` runs at start and on every config reload. It may
    //! drop only a pin the trust store has no record of: a device whose lease
    //! lapsed, whose pairing still waits for its number, or whose machine is
    //! listed to pair again (#231), keeps its pin.

    use super::drop_untrusted_pins;
    use crate::client::ClientManager;
    use crate::trust::{Caps, Term, TrustStore};

    const T0: u64 = 4_000_000_000;
    const HOUR: u64 = 3_600;

    fn fp(tag: u8) -> String {
        (0u8..32)
            .map(|i| format!("{:02x}", tag.wrapping_add(i)))
            .collect::<Vec<_>>()
            .join(":")
    }

    fn pinned_to(m: &ClientManager, fingerprint: &str) -> hops_ipc::ClientHandle {
        let h = m.add_client();
        m.set_peer_fingerprint(h, Some(fingerprint.to_string()));
        h
    }

    // LEDGER R231-15 | class B | 1 return value: service::may_pin_to_listed on a real ClientManager and TrustStore
    /// A device is pinned to a listed machine that proved its key at an
    /// address only while it still dials that address, is still pinned to
    /// no machine, and the machine is still listed (#231).
    #[test]
    fn a_device_is_pinned_only_to_what_answered_at_its_own_address() {
        use super::may_pin_to_listed;
        use std::net::SocketAddr;
        let mut trust = TrustStore::new(&fp(0x01), T0).expect("ours");
        let (listed, other) = (fp(0xa0), fp(0xc0));
        trust
            .list_to_pair_again(&listed, "iridium", T0)
            .expect("listed");
        let m = ClientManager::default();
        let h = m.add_client();
        let port = m.get_port(h).expect("a port");
        let at: SocketAddr = ([192, 0, 2, 156], port).into();
        let elsewhere: SocketAddr = ([192, 0, 2, 157], port).into();
        m.set_fix_ips(h, vec![at.ip()]);
        assert!(
            may_pin_to_listed(&m, &trust, h, &listed, at),
            "precondition: a device with no pin, dialled at its own address, where a \
             listed machine proved its key, is pinned to it"
        );
        let refused = [
            ("its address changed while the dial ran", &listed, elsewhere),
            ("the machine is not listed to pair again", &other, at),
        ];
        for (why, machine, addr) in refused {
            assert!(
                !may_pin_to_listed(&m, &trust, h, machine, addr),
                "a device was pinned though {why}: the pin would name a machine its \
                 address did not answer as"
            );
        }
        m.set_peer_fingerprint(h, Some(other.clone()));
        assert!(
            !may_pin_to_listed(&m, &trust, h, &listed, at),
            "a device already pinned to a machine was pinned to another"
        );
    }

    #[test]
    fn only_a_pin_the_trust_store_never_heard_of_is_dropped() {
        let mut trust = TrustStore::new(&fp(0x01), T0).expect("ours");
        let (lapsed, pending, stranger, listed) = (fp(0x40), fp(0x60), fp(0x80), fp(0xa0));
        trust
            .issue_with_term(&lapsed, "lapsed", Caps::OUTBOUND, Term::Secs(HOUR))
            .expect("issue");
        trust.sweep(T0 + 2 * HOUR);
        trust
            .issue(&pending, "pending", Caps::OUTBOUND)
            .expect("issue");
        trust
            .list_to_pair_again(&listed, "listed", T0)
            .expect("listed");
        assert!(
            !trust.has_live_lease(&lapsed)
                && !trust.has_live_lease(&pending)
                && !trust.is_known(&listed),
            "precondition: none holds a lease in force, and the listed one holds none"
        );

        let m = ClientManager::default();
        let (a, b, c, d) = (
            pinned_to(&m, &lapsed),
            pinned_to(&m, &pending),
            pinned_to(&m, &stranger),
            pinned_to(&m, &listed),
        );

        let dropped = drop_untrusted_pins(&m, &trust);

        assert_eq!(
            dropped,
            vec![c],
            "only the pin nothing records may go, and it must: dropped {dropped:?}"
        );
        assert_eq!(m.peer_fingerprint(a), Some(lapsed));
        assert_eq!(m.peer_fingerprint(b), Some(pending));
        assert_eq!(
            m.peer_fingerprint(d),
            Some(listed),
            "a pin to a machine listed to pair again is what folds its device into the \
             listing's card, and was measured when that machine proved its key (#231)"
        );
        assert_eq!(
            m.peer_fingerprint(c),
            None,
            "a pin nothing vouches for is dropped"
        );
    }
}

/// What a test waits on to know the daemon read its config.
#[cfg(test)]
#[derive(Default)]
struct ConfigSignals {
    /// A change to config.toml was read.
    reloaded: tokio::sync::Notify,
    /// The check for devices removed from it that the read scheduled ran.
    checked: tokio::sync::Notify,
}
