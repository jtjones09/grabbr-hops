use crate::client::ClientManager;
use crate::config::{local_caps, local_commit};
use crate::crypto::Identity;
use crate::transport::{self, ClipboardInlet, FpServerVerifier, PeerClipboard, Trust};
use hops_ipc::{ClientHandle, DEFAULT_PORT};
use hops_proto::ProtoEvent;
use local_channel::mpsc::{Receiver, Sender, channel};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Connection, Endpoint, RecvStream, SendStream, TransportConfig};
use rustls::pki_types::CertificateDer;
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    io,
    net::SocketAddr,
    rc::Rc,
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};
use thiserror::Error;
use tokio::{
    sync::Mutex,
    task::{JoinSet, spawn_local},
};

#[derive(Debug, Error)]
pub(crate) enum LanMouseConnectionError {
    #[error(transparent)]
    Bind(#[from] io::Error),
    #[error(transparent)]
    Connect(#[from] quinn::ConnectError),
    #[error(transparent)]
    Connection(#[from] quinn::ConnectionError),
    #[error(transparent)]
    Frame(#[from] transport::FrameError),
    #[error("not connected")]
    NotConnected,
    #[error("this machine may no longer drive that receiver")]
    NotPermitted,
    #[error("emulation is disabled on the target device")]
    TargetEmulationDisabled,
    #[error("connection timed out")]
    Timeout,
    #[error("receiver fingerprint did not match the expected identity")]
    FingerprintMismatch,
    #[error("the receiver refused this machine")]
    RefusedByPeer,
    #[error("the receiver holds no pairing with this machine")]
    Forgotten,
}

/// A dial that ended in a way the person at this machine may need telling
/// about, sent to the service, which decides what to say (#171).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DialRefusal {
    /// A receiver this machine holds no lease to drive answered: the service
    /// may offer to pair it.
    Untrusted {
        fingerprint: String,
        addr: SocketAddr,
    },
    /// A receiver this machine may drive refused this machine: it holds no
    /// pairing that lets this machine control it.
    RefusedByPeer {
        handle: ClientHandle,
        fingerprint: String,
        addr: SocketAddr,
    },
    /// A receiver refused this machine as one it holds no pairing with
    /// (`access_denied`, #184): if this machine holds one with it, the
    /// receiver removed this machine.
    Forgotten {
        handle: ClientHandle,
        fingerprint: String,
        addr: SocketAddr,
    },
    /// The receiver closed the link this machine dialled to it because it
    /// removed this machine (#184).
    RemovedBy {
        handle: ClientHandle,
        fingerprint: String,
    },
    /// The device's addresses answered, but as another paired machine than
    /// the one the device is pinned to.
    NotThePinnedMachine {
        handle: ClientHandle,
        seen: Vec<(SocketAddr, String)>,
    },
    /// The device's addresses answered as different machines.
    Conflict {
        handle: ClientHandle,
        seen: Vec<(SocketAddr, String)>,
    },
    /// This machine dialled the device to be driven by it (#15), and it
    /// refused: it holds no pairing that lets it drive this machine.
    WontDrive {
        handle: ClientHandle,
        fingerprint: String,
        addr: SocketAddr,
    },
    /// A device pinned to no machine was dialled at `addr`, and the machine
    /// that answered proved its key there: `fingerprint`, which is listed to
    /// pair again (#231). The service may pin the device to it. That machine
    /// was not connected: nothing about the listing lets this one drive it.
    PairAgain {
        handle: ClientHandle,
        fingerprint: String,
        addr: SocketAddr,
    },
    /// Something at `addr` refused the ALPN this machine offers to be
    /// driven, which hops v0.12 and earlier do not serve, or answered only
    /// on the port those versions listened on (#16).
    OlderVersion {
        handle: ClientHandle,
        addr: SocketAddr,
    },
    /// The device's addresses answered no dial, and a hops answered at
    /// `addr` once offered classical key exchange: a hops older than
    /// v0.13.1, which links only with X25519 and ML-KEM-768 together (#18).
    WithoutHybrid {
        handle: ClientHandle,
        addr: SocketAddr,
    },
    /// This machine dials the device to be driven by it (#15), and its
    /// hostname resolves to no address, with no other address to dial.
    NotResolved {
        handle: ClientHandle,
        hostname: String,
    },
    /// Nothing answered at the device's port, and a hops of this version
    /// answered at `addr`, the port hops listened on before v0.13: its
    /// config still names that port (#16).
    OldPort {
        handle: ClientHandle,
        addr: SocketAddr,
    },
}

/// Whether the receiver ended this connection because it will not take this
/// machine: its TLS layer refused our certificate, which arrives as a TLS
/// alert in a QUIC crypto error, or its accept path closed the connection as
/// `unauthorized`.
///
/// Our certificate is checked after our side of the handshake completes, so
/// the refusal usually lands on a connection this machine took to be open.
fn refused_by_peer(e: &quinn::ConnectionError) -> bool {
    match e {
        quinn::ConnectionError::ConnectionClosed(close) => {
            (0x100..=0x1ff).contains(&u64::from(close.error_code))
        }
        quinn::ConnectionError::ApplicationClosed(close) => {
            close.reason.as_ref() == b"unauthorized"
        }
        _ => false,
    }
}

/// What the service is told when the receiver `fingerprint` at `addr` ended
/// the dial for `handle` with `e`, if it refused this machine.
fn refusal(
    e: &quinn::ConnectionError,
    handle: ClientHandle,
    fingerprint: String,
    addr: SocketAddr,
) -> Option<DialRefusal> {
    if transport::refused_as_unknown(e) {
        Some(DialRefusal::Forgotten {
            handle,
            fingerprint,
            addr,
        })
    } else if refused_by_peer(e) {
        Some(DialRefusal::RefusedByPeer {
            handle,
            fingerprint,
            addr,
        })
    } else {
        None
    }
}

/// The error a dial ended by `e` failed with: a refusal kept apart from any
/// other failure, so the service can say which.
fn dial_error(e: quinn::ConnectionError) -> LanMouseConnectionError {
    if transport::refused_as_unknown(&e) {
        LanMouseConnectionError::Forgotten
    } else if refused_by_peer(&e) {
        LanMouseConnectionError::RefusedByPeer
    } else {
        e.into()
    }
}

const DEFAULT_CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
const KEEP_ALIVE: Duration = Duration::from_secs(8);
const MAX_IDLE: Duration = Duration::from_secs(20);

/// A live connection to one peer: the quinn connection plus our long-lived
/// reliable outbound stream (one uni stream per direction).
#[derive(Clone)]
struct PeerLink {
    conn: Connection,
    send: Arc<Mutex<SendStream>>,
    /// Whose certificate the receiver presented. Permission is checked against
    /// this on every send, not only at the handshake: trust can be withdrawn
    /// while the link stays open (#156).
    fingerprint: String,
    /// The device this machine dialled it for. An edit to the device can
    /// make it forget the fingerprint above and its address while this link
    /// stays up, and it is still that device's link (#218).
    handle: ClientHandle,
    /// The machine at the other end dialled it, to be driven by this one
    /// (#15), rather than this machine dialling it.
    dialled_in: bool,
    /// This link and no other, even one to the same address before or
    /// after it: the machine at the other end takes a crossing per link.
    serial: u64,
}

/// An event a peer sent: the device it came from, the event, and the
/// serial of the link it arrived on.
pub(crate) type Heard = (ClientHandle, ProtoEvent, u64);

/// A serial no link made before it has.
fn next_link_serial() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn client_config(
    identity: &Identity,
    trust: Trust,
    observed: Arc<StdMutex<Option<String>>>,
) -> ClientConfig {
    client_config_for(identity, trust, observed, transport::Dialler::Drives)
}

/// A dial's config for a device pinned to no machine: as
/// [`client_config`], and it also completes the handshake with a machine
/// listed to pair again, recording in `proven` the machine whose key
/// signed it (#231).
fn measuring_client_config(
    identity: &Identity,
    trust: Trust,
    observed: Arc<StdMutex<Option<String>>>,
    proven: Arc<StdMutex<Option<String>>>,
) -> ClientConfig {
    client_config_with(
        identity,
        Arc::new(FpServerVerifier::measuring(trust, observed, proven)),
        transport::Dialler::Drives,
    )
}

/// A dial's config for `role`: the ALPN it offers, and the question its
/// verifier asks of the machine that answers (#15). Only that one ALPN is
/// offered, so the role cannot be negotiated into another.
pub(crate) fn client_config_for(
    identity: &Identity,
    trust: Trust,
    observed: Arc<StdMutex<Option<String>>>,
    role: transport::Dialler,
) -> ClientConfig {
    let verifier = Arc::new(FpServerVerifier::for_role(trust, observed, role));
    client_config_with(identity, verifier, role)
}

/// A dial's config for `role`, its receiver checked by `verifier`.
fn client_config_with(
    identity: &Identity,
    verifier: Arc<FpServerVerifier>,
    role: transport::Dialler,
) -> ClientConfig {
    let mut crypto = rustls::ClientConfig::builder_with_provider(transport::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![identity.cert.clone()], identity.key.clone_key())
        .expect("client auth cert");
    crypto.alpn_protocols = vec![role.alpn().to_vec()];
    // Same hazard, mirrored: a resumed CLIENT handshake skips server-certificate
    // verification, so `FpServerVerifier` and the fail-closed fingerprint pin would
    // both be bypassed when redialing a receiver we have since revoked. Refuse
    // resumption so every dial re-proves the receiver's identity.
    crypto.resumption = rustls::client::Resumption::disabled();
    let mut config = ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(crypto).expect("quic client config"),
    ));
    let mut transport_config = TransportConfig::default();
    // MUST be > 0 or the receiver's reply uni stream is never accepted.
    transport_config.max_concurrent_uni_streams(8u8.into());
    transport_config.keep_alive_interval(Some(KEEP_ALIVE));
    transport_config.max_idle_timeout(Some(MAX_IDLE.try_into().expect("idle timeout")));
    config.transport_config(Arc::new(transport_config));
    config
}

/// Fingerprint of the peer's leaf cert from a completed handshake. quinn hands
/// the presented chain as `Vec<CertificateDer>`. Reading it off the specific
/// connection is race-free, unlike the shared `observed` slot (which concurrent
/// dials to other handles can clobber). Mirrors `listen::peer_fingerprint`.
fn peer_fingerprint(conn: &Connection) -> Option<String> {
    let identity = conn.peer_identity()?;
    let certs = identity.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    certs.first().map(transport::fingerprint_of)
}

/// What a dial reached.
enum Landed {
    /// A receiver this machine may drive: its link, with the input stream open.
    Link(PeerLink),
    /// A receiver this machine approved driving and has not yet compared a
    /// number with (#167). No stream is opened on it until both machines
    /// confirm.
    Pairing {
        conn: Connection,
        fingerprint: String,
    },
}

async fn connect(
    endpoint: Endpoint,
    cfg: ClientConfig,
    addr: SocketAddr,
    expected_fp: Option<String>,
    trust: Trust,
    handle: ClientHandle,
) -> Result<(Landed, SocketAddr), (SocketAddr, LanMouseConnectionError)> {
    log::info!("connecting to {addr} ...");
    // server_name is the SNI label; trust is by fingerprint, so it is not
    // trust-relevant — a fixed label is fine.
    let connecting = endpoint
        .connect_with(cfg, addr, "grabbr")
        .map_err(|e| (addr, e.into()))?;
    let conn = match tokio::time::timeout(DEFAULT_CONNECTION_TIMEOUT, connecting).await {
        Err(_) => return Err((addr, LanMouseConnectionError::Timeout)),
        // The receiver's refusal, when it lands before our side of the
        // handshake completed.
        Ok(Err(e)) if transport::refused_as_unknown(&e) => {
            return Err((addr, LanMouseConnectionError::Forgotten));
        }
        Ok(Err(e)) => return Err((addr, e.into())),
        Ok(Ok(conn)) => conn,
    };
    // Fail-closed fingerprint pin. `FpServerVerifier` only proves the receiver
    // is *some* allowlisted peer; when this client's identity is already known
    // (a prior handshake, or discovery), the raced address MUST
    // present that exact leaf-cert fingerprint — otherwise a poisoned or
    // ambiguous address that completes an allowlisted handshake could win the
    // race and receive input meant for a different machine.
    if let Some(expected) = &expected_fp {
        let actual = peer_fingerprint(&conn);
        if actual.as_deref() != Some(expected.as_str()) {
            log::warn!(
                "{addr}: receiver fingerprint {} != expected {expected}; rejecting",
                actual.as_deref().unwrap_or("<none>")
            );
            conn.close(0u32.into(), b"fingerprint mismatch");
            return Err((addr, LanMouseConnectionError::FingerprintMismatch));
        }
    }
    // The verifier checked permission during the handshake; it can have been
    // withdrawn since. Checked again before the stream any frame goes on.
    let Some(fingerprint) = peer_fingerprint(&conn) else {
        conn.close(0u32.into(), b"no certificate");
        return Err((addr, LanMouseConnectionError::NotPermitted));
    };
    let (drive, pairing) = {
        let t = trust.read().expect("lock");
        (t.we_may_drive(&fingerprint), t.is_pairing(&fingerprint))
    };
    if !drive && pairing {
        return Ok((Landed::Pairing { conn, fingerprint }, addr));
    }
    if !drive {
        log::warn!("{addr}: permission to drive {fingerprint} was withdrawn during the handshake");
        conn.close(0u32.into(), b"not permitted");
        return Err((addr, LanMouseConnectionError::NotPermitted));
    }
    let send = conn.open_uni().await.map_err(|e| (addr, dial_error(e)))?;
    Ok((
        Landed::Link(PeerLink {
            conn,
            send: Arc::new(Mutex::new(send)),
            fingerprint,
            handle,
            dialled_in: false,
            serial: next_link_serial(),
        }),
        addr,
    ))
}

/// Whether `event` only lets go of something the receiver is holding for us.
///
/// These still go to a receiver this machine may no longer drive. Refusing
/// them cannot take control away from anyone, and would leave a key or button
/// held over there until its watchdog notices.
fn only_lets_go(event: &ProtoEvent) -> bool {
    use input_event::{Event, KeyboardEvent, PointerEvent};
    match event {
        ProtoEvent::Leave(_) => true,
        ProtoEvent::Input(Event::Keyboard(KeyboardEvent::Key { state, .. })) => *state == 0,
        ProtoEvent::Input(Event::Keyboard(KeyboardEvent::Modifiers {
            depressed, latched, ..
        })) => *depressed == 0 && *latched == 0,
        ProtoEvent::Input(Event::Pointer(PointerEvent::Button { state, .. })) => *state == 0,
        _ => false,
    }
}

/// What to do with the fingerprints a failed parallel dial observed.
#[derive(Debug, PartialEq)]
enum TrustPrompt {
    /// nothing answered
    Nothing,
    /// every address that answered agrees on one identity — offer it
    Offer { addr: SocketAddr, fp: String },
    /// the addresses answered as DIFFERENT machines
    Conflict,
}

/// Decide from what the addresses actually said, not from which one spoke last.
///
/// With a shared observed-slot this was implicitly `Offer(whatever finished
/// last)`, so an impostor that simply answers slower than the real receiver
/// decided which fingerprint the user was asked to trust — and the user, who
/// just added this device and is expecting a prompt, approves it (#72).
///
/// A conflict is not a tie to be broken. Two machines answering for one name is
/// the alarm, and it cannot be resolved by a prompt that names neither address.
fn decide_trust_prompt(seen: &[(SocketAddr, String)]) -> TrustPrompt {
    let mut distinct: Vec<&String> = seen.iter().map(|(_, fp)| fp).collect();
    distinct.sort();
    distinct.dedup();
    match distinct.len() {
        0 => TrustPrompt::Nothing,
        1 => {
            let (addr, fp) = &seen[0];
            TrustPrompt::Offer {
                addr: *addr,
                fp: fp.clone(),
            }
        }
        _ => TrustPrompt::Conflict,
    }
}

/// What a failed dial for a device tells of the machine at its address
/// (#257): `Some(Some(..))` the machine that signed for its certificate at
/// an address the device still `dials`, and where; `Some(None)` that its
/// addresses answered as different machines, so it reached no one machine;
/// `None` that it learned nothing, and an earlier read stands.
///
/// Only a machine that signed counts: what an address presented without
/// signing proves nothing, as for [`listed_machine_measured`], and any
/// machine can present another's certificate.
fn what_the_dial_read(
    seen: &[(SocketAddr, String)],
    proven: &[(SocketAddr, String)],
    dials: impl Fn(SocketAddr) -> bool,
) -> Option<Option<(SocketAddr, String)>> {
    match decide_trust_prompt(seen) {
        TrustPrompt::Offer { fp, .. } => proven
            .iter()
            .find(|(at, p)| *p == fp && dials(*at))
            .map(|(at, _)| Some((*at, fp))),
        TrustPrompt::Conflict => Some(None),
        TrustPrompt::Nothing => None,
    }
}

/// One address in a parallel dial, with the fingerprint slot for THAT address.
///
/// The slots must not be shared. A hostname resolving to several addresses does
/// NOT mean they are the same machine — an extra A record, an mDNS spoof or a
/// stale DHCP lease now held by someone else all produce exactly that shape, and
/// that is the case where knowing which address answered with which identity
/// matters most (#72).
struct Dial {
    addr: SocketAddr,
    cfg: ClientConfig,
    observed: Arc<StdMutex<Option<String>>>,
    /// The machine whose key signed this address's handshake, if it did.
    proven: Arc<StdMutex<Option<String>>>,
}

/// The machine listed to pair again (#231) that a dial for a device pinned
/// to no machine measured, and an address it proved its key at.
///
/// Measured means every address that answered answered as that one machine,
/// and at least one of them signed the handshake with its key. What an
/// address presented without signing proves nothing: any machine can send
/// another's certificate. A certificate refused at the certificate step is
/// refused before its signature is checked; a measuring dial checks the
/// signature first (#257).
fn listed_machine_measured(
    seen: &[(SocketAddr, String)],
    proven: &[(SocketAddr, String)],
    trust: &Trust,
) -> Option<(SocketAddr, String)> {
    let TrustPrompt::Offer { fp, .. } = decide_trust_prompt(seen) else {
        return None;
    };
    let (at, _) = proven.iter().find(|(_, p)| *p == fp)?;
    let listed = trust.read().expect("lock").to_pair_again(&fp).is_some();
    listed.then_some((*at, fp))
}

async fn connect_any(
    endpoint: &Endpoint,
    dials: &[Dial],
    expected_fp: Option<String>,
    trust: &Trust,
    handle: ClientHandle,
) -> Result<(Landed, SocketAddr), LanMouseConnectionError> {
    let addrs: Vec<SocketAddr> = dials.iter().map(|d| d.addr).collect();
    let mut joinset = JoinSet::new();
    for d in dials {
        let endpoint = endpoint.clone();
        let cfg = d.cfg.clone();
        let addr = d.addr;
        let expected = expected_fp.clone();
        joinset.spawn_local(connect(
            endpoint,
            cfg,
            addr,
            expected,
            trust.clone(),
            handle,
        ));
    }
    // if every candidate failed the identity pin (not a transport error), surface
    // that distinctly so the caller logs the right recovery guidance.
    let mut only_mismatch = !addrs.is_empty();
    let mut refused = false;
    let mut forgotten = false;
    loop {
        match joinset.join_next().await {
            None => {
                return Err(if only_mismatch {
                    LanMouseConnectionError::FingerprintMismatch
                } else if forgotten {
                    LanMouseConnectionError::Forgotten
                } else if refused {
                    LanMouseConnectionError::RefusedByPeer
                } else {
                    LanMouseConnectionError::NotConnected
                });
            }
            Some(r) => match r.expect("join error") {
                Ok(conn) => return Ok(conn),
                Err((a, e)) => {
                    if !matches!(e, LanMouseConnectionError::FingerprintMismatch) {
                        only_mismatch = false;
                    }
                    refused |= matches!(e, LanMouseConnectionError::RefusedByPeer);
                    forgotten |= matches!(e, LanMouseConnectionError::Forgotten);
                    log::warn!("failed to connect to {a}: `{e}`");
                }
            },
        };
    }
}

/// Which machine each device is, for a question asked of the trust store
/// about it: the machine its link proved, else the one it is pinned to. A
/// device with neither is no known machine.
///
/// One answer for every such question, so whether this machine may drive a
/// device and whether the device has an edge here cannot disagree (#259).
#[derive(Clone)]
pub(crate) struct Machines {
    conns: Rc<Mutex<HashMap<SocketAddr, PeerLink>>>,
    client_manager: ClientManager,
}

impl Machines {
    /// The machine device `handle` is: the one its link proved, else the one
    /// it is pinned to.
    pub(crate) async fn of(&self, handle: ClientHandle) -> Option<String> {
        let proved = match self.client_manager.active_addr(handle) {
            Some(addr) => self
                .conns
                .lock()
                .await
                .get(&addr)
                .map(|link| link.fingerprint.clone()),
            None => None,
        };
        proved.or_else(|| self.client_manager.peer_fingerprint(handle))
    }
}

pub(crate) struct LanMouseConnection {
    endpoint: Endpoint,
    client_manager: ClientManager,
    conns: Rc<Mutex<HashMap<SocketAddr, PeerLink>>>,
    connecting: Rc<Mutex<HashSet<ClientHandle>>>,
    recv_rx: Receiver<Heard>,
    recv_tx: Sender<Heard>,
    ping_response: Rc<RefCell<HashSet<SocketAddr>>>,
    /// Material for building a FRESH client config per dial. The observed-
    /// fingerprint slot MUST NOT be shared: it is written by the TLS verifier and
    /// read by the failing dial's error path, so one process-wide slot let a
    /// concurrent dial to another peer overwrite it — losing the trust prompt, or
    /// raising it for the wrong machine.
    identity: Arc<Identity>,
    trust: Trust,
    /// inbound clipboard text received from peers, forwarded to the service.
    clipboard_in: Sender<PeerClipboard>,
    /// signals the service that this client's peer_fingerprint was just learned,
    /// so it can persist it AND push the new state to the frontend. Without this
    /// the join key is in-memory only and never reaches the UI, so every device
    /// renders as two cards -- one client row, one trusted row.
    persist_tx: Sender<ClientHandle>,
    /// Dials that ended in a way the user may need telling about. An untrusted
    /// receiver becomes a `ConnectionAttempt` so the UI can offer to authorize
    /// it — without this, an untrusted RECEIVER is only ever a log line and the
    /// user has no in-app way to trust it (the inbound path has had a prompt
    /// all along; the outbound path never did). A receiver that refuses this
    /// machine, or answers as another machine, becomes a notice (#171).
    refusals: Sender<DialRefusal>,
    /// signals the service that a client's LIVE state changed — the peer came
    /// up, went away, or answered with different capabilities — so the frontend
    /// can be told. `persist_tx` cannot serve: it also writes the config file,
    /// and it only fires when a fingerprint is newly learned. Without this
    /// channel nothing republishes a client after its first publication, so the
    /// sender keeps showing whatever was true when the link was first made.
    state_tx: Sender<ClientHandle>,
    /// Dials that reached a machine mid-pairing, held until both confirm
    /// (#167). The dial stays in `connecting` meanwhile, so a crossing opens
    /// no second connection.
    pairings: crate::pairing::Pairings,
    /// What those attempts tell the service, until it takes it.
    pairing_events: Option<Receiver<crate::pairing::PairingEvent>>,
}

impl LanMouseConnection {
    pub(crate) fn new(
        identity: Arc<Identity>,
        client_manager: ClientManager,
        trust: Trust,
        clipboard_in: Sender<PeerClipboard>,
        refusals: Sender<DialRefusal>,
        persist_tx: Sender<ClientHandle>,
        state_tx: Sender<ClientHandle>,
    ) -> Result<Self, LanMouseConnectionError> {
        transport::install_crypto_provider();
        let endpoint = Endpoint::client("0.0.0.0:0".parse().expect("valid addr"))?;
        // deliberately NO set_default_client_config — every dial builds its own so
        // each carries a private observed-fingerprint slot (see the field docs).
        let (recv_tx, recv_rx) = channel();
        let (pairings, pairing_events) = crate::pairing::Pairings::new();
        Ok(Self {
            pairings,
            pairing_events: Some(pairing_events),
            endpoint,
            client_manager,
            conns: Default::default(),
            connecting: Default::default(),
            recv_rx,
            recv_tx,
            ping_response: Default::default(),
            identity,
            trust,
            clipboard_in,
            refusals,
            persist_tx,
            state_tx,
        })
    }

    /// The attempts this connection holds for machines mid-pairing, for the
    /// service to answer. Grabbed before the connection moves into `Capture`.
    pub(crate) fn pairings(&self) -> crate::pairing::Pairings {
        self.pairings.clone()
    }

    /// What those attempts tell the service. Once: `None` after the first.
    pub(crate) fn take_pairing_events(&mut self) -> Option<Receiver<crate::pairing::PairingEvent>> {
        self.pairing_events.take()
    }

    /// Hold this connection's attempts on `pairings`, the listener's, so a
    /// machine holds one attempt per machine it pairs with, whichever
    /// machine dialled (see `crate::pairing::preferred`). Before any dial:
    /// each dial takes its own handle when it starts. Its own events go
    /// with its own board.
    pub(crate) fn share_pairings(&mut self, pairings: crate::pairing::Pairings) {
        self.pairings = pairings;
        self.pairing_events = None;
    }

    /// The next event a peer sent, with the device it came from and the
    /// link it arrived on ([`Self::link_serial`]).
    pub(crate) async fn recv(&mut self) -> Heard {
        self.recv_rx.recv().await.expect("channel closed")
    }

    /// Whether the peer for `handle` advertised support for `cap` (a
    /// [`hops_proto::caps`] bit) via the Capability handshake. False if no
    /// Capability was received (older peer, or not yet negotiated), so
    /// capability-gated emissions fall back to the pre-capability behavior.
    pub(crate) fn peer_supports(&self, handle: ClientHandle, cap: u32) -> bool {
        self.client_manager.peer_caps(handle) & cap != 0
    }

    /// A handle for force-closing outgoing sessions when trust is revoked.
    /// Grabbed before this connection is moved into `Capture`.
    pub(crate) fn revoker(&self) -> OutboundRevoker {
        OutboundRevoker {
            conns: self.conns.clone(),
            client_manager: self.client_manager.clone(),
            state_tx: self.state_tx.clone(),
            trust: self.trust.clone(),
        }
    }

    /// A handle that takes a link a machine dialled to be driven by this one
    /// as its device's link (#15). Grabbed before this connection is moved
    /// into `Capture`.
    pub(crate) fn adopter(&self) -> Adopter {
        Adopter {
            session: Session {
                client_manager: self.client_manager.clone(),
                conns: self.conns.clone(),
                recv_tx: self.recv_tx.clone(),
                ping_response: self.ping_response.clone(),
                trust: self.trust.clone(),
                clipboard_in: self.clipboard_in.clone(),
                refusals: self.refusals.clone(),
                state_tx: self.state_tx.clone(),
            },
        }
    }

    /// A handle for broadcasting local clipboard changes to the connected
    /// peers the pairing shares it with. Grabbed before this connection is
    /// moved into `Capture` so the service can drive it directly.
    pub(crate) fn clipboard_sender(&self) -> ClipboardSender {
        ClipboardSender {
            conns: self.conns.clone(),
            trust: self.trust.clone(),
            clients: self.client_manager.clone(),
        }
    }

    /// The address `handle`'s connection is open to, if it has one.
    pub(crate) fn active_addr(&self, handle: ClientHandle) -> Option<SocketAddr> {
        self.client_manager.active_addr(handle)
    }

    /// Which link `handle` is on now, if it has one. A crossing its peer
    /// took on one link is not taken on the next: the peer drops what
    /// arrives on a link no Enter crossed (#212).
    pub(crate) async fn link_serial(&self, handle: ClientHandle) -> Option<u64> {
        let addr = self.client_manager.active_addr(handle)?;
        self.conns.lock().await.get(&addr).map(|link| link.serial)
    }

    /// Whether `handle`'s peer last said it is injecting input.
    pub(crate) fn peer_alive(&self, handle: ClientHandle) -> bool {
        self.client_manager.alive(handle)
    }

    /// Whether `handle`'s peer has answered a ping on its current link, and
    /// so whether [`Self::peer_alive`] is its answer or only its silence.
    pub(crate) fn peer_answered(&self, handle: ClientHandle) -> bool {
        self.client_manager.answered(handle)
    }

    /// Whether this machine's trust store refuses to let it drive `handle`'s
    /// peer: the machine its link proved, else the one the device is pinned
    /// to ([`Machines::of`]). A device with neither is not known to be
    /// refused.
    pub(crate) async fn may_not_drive(&self, handle: ClientHandle) -> bool {
        self.machines()
            .of(handle)
            .await
            .is_some_and(|fingerprint| !self.trust.read().expect("lock").we_may_drive(&fingerprint))
    }

    /// Which machine each device is, as [`Self::may_not_drive`] asks it.
    /// Grabbed before this connection is moved into `Capture`.
    pub(crate) fn machines(&self) -> Machines {
        Machines {
            conns: self.conns.clone(),
            client_manager: self.client_manager.clone(),
        }
    }

    pub(crate) async fn send(
        &self,
        event: ProtoEvent,
        handle: ClientHandle,
    ) -> Result<(), LanMouseConnectionError> {
        if let Some(addr) = self.client_manager.active_addr(handle) {
            let link = {
                let conns = self.conns.lock().await;
                conns.get(&addr).cloned()
            };
            if let Some(link) = link {
                if !self.may_drive(&link) {
                    log::warn!(
                        "client {handle}: this machine may no longer drive {}; closing the link",
                        link.fingerprint
                    );
                    disconnect(
                        &self.client_manager,
                        handle,
                        addr,
                        Some(&link.conn),
                        &self.conns,
                        &self.state_tx,
                    )
                    .await;
                    return Err(LanMouseConnectionError::NotPermitted);
                }
                if !self.client_manager.alive(handle) {
                    return Err(LanMouseConnectionError::TargetEmulationDisabled);
                }
                // Bounded, or a peer that stops reading freezes the capture task
                // that is draining this machine's own input (#64). Dropping the
                // future on timeout abandons the stalled write rather than
                // pinning the task; the peer is then disconnected exactly as a
                // write error would.
                let result = tokio::time::timeout(transport::INPUT_SEND_TIMEOUT, async {
                    let mut send = link.send.lock().await;
                    transport::write_frame(&mut send, event).await
                })
                .await;
                self.settle(result, event, handle, addr, &link).await;
                return Ok(());
            }
        }

        // not connected yet — connect in the background (lazy connect)
        self.start_dial(handle).await;
        Err(LanMouseConnectionError::NotConnected)
    }

    /// Dial `handle` now if it has no connection, rather than when the pointer
    /// next crosses to it. For a device being added (#195).
    pub(crate) async fn dial(&self, handle: ClientHandle) {
        if self.client_manager.active_addr(handle).is_none() {
            self.start_dial(handle).await;
        }
    }

    /// Start a dial to `handle` in the background, unless one is under way.
    async fn start_dial(&self, handle: ClientHandle) {
        let mut connecting = self.connecting.lock().await;
        if !connecting.contains(&handle) {
            connecting.insert(handle);
            spawn_local(connect_to_handle(
                self.endpoint.clone(),
                self.client_manager.clone(),
                handle,
                self.conns.clone(),
                self.connecting.clone(),
                self.recv_tx.clone(),
                self.ping_response.clone(),
                self.identity.clone(),
                self.trust.clone(),
                self.clipboard_in.clone(),
                self.refusals.clone(),
                self.persist_tx.clone(),
                self.state_tx.clone(),
                self.pairings.clone(),
            ));
        }
    }

    /// Send `event` over the connection already open to `addr`, sent on
    /// behalf of `handle`. Never dials, and does not ask whether the client
    /// still exists or its peer is injecting.
    ///
    /// For the frames that end a visit. They belong on the connection the
    /// visit's input went to, and that connection outlives the client: the
    /// service removes a client before capture lets go of it.
    pub(crate) async fn send_to(
        &self,
        event: ProtoEvent,
        handle: ClientHandle,
        addr: SocketAddr,
    ) -> Result<(), LanMouseConnectionError> {
        let link = {
            let conns = self.conns.lock().await;
            conns.get(&addr).cloned()
        };
        let Some(link) = link else {
            return Err(LanMouseConnectionError::NotConnected);
        };
        if !only_lets_go(&event) && !self.may_drive(&link) {
            return Err(LanMouseConnectionError::NotPermitted);
        }
        // Bounded exactly as in `send`, and for the same reason (#64).
        let result = tokio::time::timeout(transport::INPUT_SEND_TIMEOUT, async {
            let mut send = link.send.lock().await;
            transport::write_frame(&mut send, event).await
        })
        .await;
        self.settle(result, event, handle, addr, &link).await;
        Ok(())
    }

    /// Whether this machine may still drive the receiver at the end of `link`.
    fn may_drive(&self, link: &PeerLink) -> bool {
        self.trust
            .read()
            .expect("lock")
            .we_may_drive(&link.fingerprint)
    }

    /// Log a bounded write's outcome, and disconnect the peer if it failed.
    async fn settle(
        &self,
        result: Result<Result<(), transport::FrameError>, tokio::time::error::Elapsed>,
        event: ProtoEvent,
        handle: ClientHandle,
        addr: SocketAddr,
        link: &PeerLink,
    ) {
        match result {
            Ok(Ok(())) => log::trace!("{event} >->->->->- {addr}"),
            Ok(Err(e)) => {
                log::warn!("client {handle} failed to send: {e}");
                disconnect(
                    &self.client_manager,
                    handle,
                    addr,
                    Some(&link.conn),
                    &self.conns,
                    &self.state_tx,
                )
                .await;
            }
            Err(_) => {
                log::warn!(
                    "client {handle} stopped reading its input stream for {:?} — \
                     dropping it rather than letting it freeze capture on this machine",
                    transport::INPUT_SEND_TIMEOUT
                );
                disconnect(
                    &self.client_manager,
                    handle,
                    addr,
                    Some(&link.conn),
                    &self.conns,
                    &self.state_tx,
                )
                .await;
            }
        }
    }
}

/// Takes a link a machine dialled to be driven by this one (#15) as the
/// link of the device pinned to it, and drives it like a link this machine
/// dialled: every event this machine sends over it is checked against the
/// lease as it goes, as on any other.
#[derive(Clone)]
pub(crate) struct Adopter {
    session: Session,
}

impl Adopter {
    /// Hand capture `heard` as if a link had.
    #[cfg(test)]
    pub(crate) fn inject_heard(&self, heard: Heard) {
        let _ = self.session.recv_tx.send(heard);
    }

    /// Take `dialled` as `handle`'s link. Refused, and closed, unless this
    /// machine still may drive the machine that dialled, `handle` is pinned
    /// to it and is switched on, and no link this machine dialled to it is
    /// up. A link it dialled earlier is replaced: the newer one is the one
    /// its network still carries. Returns whether it was taken.
    pub(crate) async fn adopt(
        &self,
        handle: ClientHandle,
        dialled: crate::listen::DialledIn,
    ) -> bool {
        let crate::listen::DialledIn {
            conn,
            fingerprint,
            addr,
        } = dialled;
        let s = &self.session;
        let refuse = |why: &'static [u8], what: &str| {
            log::info!(
                "client {handle}: not taking the link {fingerprint} dialled from {addr}: {what}"
            );
            conn.close(0u32.into(), why);
            false
        };
        if !s.trust.read().expect("lock").we_may_drive(&fingerprint) {
            return refuse(b"not permitted", "this machine may not drive it");
        }
        if s.client_manager.peer_fingerprint(handle).as_deref() != Some(fingerprint.as_str()) {
            return refuse(
                b"not this device",
                "the device is pinned to another machine",
            );
        }
        if !s.client_manager.is_on(handle) {
            return refuse(b"switched off", "the device is switched off");
        }
        let send = match tokio::time::timeout(DEFAULT_CONNECTION_TIMEOUT, conn.open_uni()).await {
            Ok(Ok(send)) => send,
            _ => return refuse(b"bye", "its input stream did not open"),
        };
        let link = PeerLink {
            conn: conn.clone(),
            send: Arc::new(Mutex::new(send)),
            fingerprint: fingerprint.clone(),
            handle,
            dialled_in: true,
            serial: next_link_serial(),
        };
        let mut open = s.conns.lock().await;
        if let Some(current) = s.client_manager.active_addr(handle) {
            match open.get(&current) {
                Some(old) if old.dialled_in => {
                    old.conn.close(0u32.into(), b"replaced");
                    open.remove(&current);
                }
                Some(_) => {
                    drop(open);
                    return refuse(b"already linked", "this machine's own link to it is up");
                }
                None => {}
            }
        }
        log::info!(
            "client ({handle}) connected: {fingerprint} dialled in from {addr} to be driven"
        );
        s.client_manager.set_active_addr(handle, Some(addr));
        s.client_manager.set_removed_by_peer(handle, false);
        // Its machine dials this one: seen, not assumed. A dial turned away
        // above says nothing about how the device is reached.
        s.client_manager.set_dials_us(handle, true);
        open.insert(addr, link.clone());
        drop(open);
        let _ = s.state_tx.send(handle);
        run_link(s.clone(), handle, addr, link, None).await;
        true
    }
}

/// Broadcasts clipboard text to each connected peer the pairing shares it
/// with, each on its own ephemeral uni stream. Cloneable handle over the
/// shared connection map.
#[derive(Clone)]
pub(crate) struct ClipboardSender {
    conns: Rc<Mutex<HashMap<SocketAddr, PeerLink>>>,
    trust: Trust,
    /// The device switches: none of the clipboard goes to a machine that is
    /// switched off.
    clients: ClientManager,
}

/// One clipboard-failure line a minute is enough to tell you it is dropping,
/// without a persistently unreachable peer flooding the log.
const CLIP_LOG_DEBOUNCE: std::time::Duration = std::time::Duration::from_secs(60);
thread_local! {
    static PREV_CLIP_LOG: std::cell::Cell<Option<std::time::Instant>> =
        const { std::cell::Cell::new(None) };
}

impl ClipboardSender {
    pub(crate) async fn broadcast(&self, text: String) {
        let conns: Vec<Connection> = {
            let conns = self.conns.lock().await;
            let trust = self.trust.read().expect("lock");
            // Sent only where the lease says so (#186), so a device that was
            // removed while its link stayed up is not sent it either, and
            // never to a machine switched off here (#218).
            conns
                .values()
                .filter(|l| trust.clipboard_to(&l.fingerprint))
                .filter(|l| {
                    self.clients
                        .switch_allows_clipboard(&l.fingerprint, Some(l.handle))
                })
                .map(|l| l.conn.clone())
                .collect()
        };
        for conn in conns {
            let text = text.clone();
            spawn_local(async move {
                match tokio::time::timeout(
                    transport::CLIPBOARD_IO_TIMEOUT,
                    transport::send_clipboard(&conn, &text),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    // WARN, not debug. Every failure here was invisible on a
                    // normal install: the launchers run at HOPS_LOG_LEVEL=info,
                    // so a clipboard that silently stopped working left no trace
                    // at all -- reported from the rig as "copy paste is now
                    // broken", then "now its working again", with 69 MB of log
                    // and not one clipboard line in it.
                    //
                    // Debounced because a peer that is persistently unreachable
                    // would otherwise flood; one line a minute is enough to tell
                    // you the clipboard is dropping.
                    Ok(Err(e)) => {
                        crate::debounce!(
                            PREV_CLIP_LOG,
                            CLIP_LOG_DEBOUNCE,
                            log::warn!("clipboard not shared with a peer: {e}")
                        );
                    }
                    // dropping the send future on timeout abandons a stuck
                    // open_uni/write instead of pinning the task indefinitely
                    Err(_) => {
                        crate::debounce!(
                            PREV_CLIP_LOG,
                            CLIP_LOG_DEBOUNCE,
                            log::warn!(
                                "clipboard not shared with a peer: it did not accept the \
                             text within {:?}",
                                transport::CLIPBOARD_IO_TIMEOUT
                            )
                        );
                    }
                }
            });
        }
    }
}

/// Rebind the client endpoint to a fresh OS-chosen UDP socket. quinn pins a
/// per-path source IP at the QUIC handshake; after a sleep/wake or interface
/// bounce that IP can vanish, and every send then fails with EADDRNOTAVAIL —
/// which quinn-udp silently swallows (treats UDP loss as non-fatal), so the
/// reconnect machinery never sees it and the reused endpoint keeps selecting the
/// dead source IP. Swapping in a fresh socket before each (re)connect forces
/// quinn to re-select the source address against the current interface table.
/// Idempotent + cheap on cold start; on bind error the old socket is retained.
fn rebind_endpoint(endpoint: &Endpoint) {
    match std::net::UdpSocket::bind("0.0.0.0:0") {
        Ok(sock) => match endpoint.rebind(sock) {
            Ok(()) => {
                log::info!("rebound client endpoint to a fresh socket (interface/wake recovery)")
            }
            Err(e) => log::warn!("endpoint rebind failed, keeping existing socket: {e}"),
        },
        Err(e) => log::warn!("could not bind a fresh socket to rebind endpoint: {e}"),
    }
}

#[allow(clippy::too_many_arguments)]
async fn connect_to_handle(
    endpoint: Endpoint,
    client_manager: ClientManager,
    handle: ClientHandle,
    conns: Rc<Mutex<HashMap<SocketAddr, PeerLink>>>,
    connecting: Rc<Mutex<HashSet<ClientHandle>>>,
    tx: Sender<Heard>,
    ping_response: Rc<RefCell<HashSet<SocketAddr>>>,
    identity: Arc<Identity>,
    trust: Trust,
    clipboard_in: Sender<PeerClipboard>,
    refusals: Sender<DialRefusal>,
    persist_tx: Sender<ClientHandle>,
    state_tx: Sender<ClientHandle>,
    pairings: crate::pairing::Pairings,
) -> Result<(), LanMouseConnectionError> {
    log::info!("client {handle} connecting ...");
    // Swap in a fresh UDP socket before every (re)connect so a sleep/wake or
    // interface change can't strand us on a dead source IP (see rebind_endpoint).
    rebind_endpoint(&endpoint);
    if let Some(addrs) = client_manager.get_ips(handle) {
        let port = client_manager.get_port(handle).unwrap_or(DEFAULT_PORT);
        let addrs = addrs
            .into_iter()
            .map(|a| SocketAddr::new(a, port))
            .collect::<Vec<_>>();
        log::info!("client ({handle}) connecting ... (ips: {addrs:?})");
        // Pin to the client's known identity (if any) so the parallel race
        // fails closed against a wrong-but-allowlisted receiver at a raced addr.
        let expected_fp = client_manager.peer_fingerprint(handle);
        // ONE SLOT PER ADDRESS. The previous comment here reasoned that "every
        // address raced below is the SAME intended peer, so they may share it".
        // That is the assumption #72 breaks: a hostname resolving to two
        // addresses does not mean two addresses of one machine. With a shared
        // slot the LAST verifier to run wins, so an impostor that simply answers
        // slower than the real receiver decides which fingerprint the user is
        // asked to trust — and the user, who just added this device and is
        // expecting a prompt, approves it.
        // A device pinned to no machine measures which machine answers at
        // its address: one listed to pair again is made to prove its key,
        // so that the device can be pinned to it (#231).
        let unpinned = expected_fp.is_none();
        let dials: Vec<Dial> = addrs
            .iter()
            .map(|&addr| {
                let observed = Arc::new(StdMutex::new(None));
                let proven = Arc::new(StdMutex::new(None));
                let cfg = if unpinned {
                    measuring_client_config(
                        &identity,
                        trust.clone(),
                        observed.clone(),
                        proven.clone(),
                    )
                } else {
                    client_config(&identity, trust.clone(), observed.clone())
                };
                Dial {
                    addr,
                    cfg,
                    observed,
                    proven,
                }
            })
            .collect();
        let (landed, addr) = match connect_any(&endpoint, &dials, expected_fp, &trust, handle).await
        {
            Ok(c) => c,
            Err(e) => {
                connecting.lock().await.remove(&handle);
                // What each address answered as, whatever went wrong after.
                let seen: Vec<(SocketAddr, String)> = dials
                    .iter()
                    .filter_map(|d| {
                        d.observed
                            .lock()
                            .expect("lock")
                            .take()
                            .map(|fp| (d.addr, fp))
                    })
                    .collect();
                let proven: Vec<(SocketAddr, String)> = dials
                    .iter()
                    .filter_map(|d| d.proven.lock().expect("lock").take().map(|fp| (d.addr, fp)))
                    .collect();
                // Which machine this device's address reached, refused or
                // not, so that machine's dial-in finds this device rather
                // than a second one for it (#257).
                if let Some(read) =
                    what_the_dial_read(&seen, &proven, |at| client_manager.targets(handle, at))
                {
                    client_manager.set_answered_as(handle, read);
                }
                if let Some((addr, fingerprint)) = listed_machine_measured(&seen, &proven, &trust) {
                    log::info!(
                        "client {handle}: {addr} proved it is {fingerprint}, which is listed \
                         to pair again; it is not connected"
                    );
                    let _ = refusals.send(DialRefusal::PairAgain {
                        handle,
                        fingerprint,
                        addr,
                    });
                    return Err(e);
                }
                match e {
                    // The handshake succeeded, so the machine that answered is
                    // one this machine may drive, but it is not the one this
                    // device is pinned to: the address now reaches another
                    // paired machine.
                    LanMouseConnectionError::FingerprintMismatch => {
                        log::warn!(
                            "client {handle}: its address answered as another paired machine \
                             than the one it is pinned to, so it was not connected. Seen: {}",
                            seen.iter()
                                .map(|(a, f)| format!("{a} -> {f}"))
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                        let _ = refusals.send(DialRefusal::NotThePinnedMachine { handle, seen });
                    }
                    _ => match decide_trust_prompt(&seen) {
                        // Nothing answered at the port hops listens on. An
                        // older hops may still answer at the port it used to
                        // (#16): asked, so the person hears why, not just
                        // that it is unreachable.
                        TrustPrompt::Nothing if !addrs.is_empty() => {
                            let ips: Vec<_> = addrs.iter().map(|a| a.ip()).collect();
                            let refusals = refusals.clone();
                            spawn_local(async move {
                                // A hops older than v0.13.1 answers only a
                                // classical offer (#18).
                                if let Some(addr) =
                                    crate::dial_back::without_hybrid_at(&ips, port).await
                                {
                                    let _ =
                                        refusals.send(DialRefusal::WithoutHybrid { handle, addr });
                                    return;
                                }
                                if port != DEFAULT_PORT {
                                    return;
                                }
                                let at = crate::dial_back::older_version_at(
                                    &ips,
                                    hops_ipc::PORT_BEFORE_V013,
                                )
                                .await;
                                let refusal = at.map(|answer| match answer {
                                    crate::dial_back::LegacyAnswer::OlderVersion(addr) => {
                                        DialRefusal::OlderVersion { handle, addr }
                                    }
                                    crate::dial_back::LegacyAnswer::OldPort(addr) => {
                                        DialRefusal::OldPort { handle, addr }
                                    }
                                });
                                if let Some(refusal) = refusal {
                                    let _ = refusals.send(refusal);
                                }
                            });
                        }
                        TrustPrompt::Nothing => {}
                        TrustPrompt::Offer { addr, fp }
                            if matches!(e, LanMouseConnectionError::Forgotten) =>
                        {
                            log::warn!(
                                "client {handle}: {addr} ({fp}) refused this machine as one it \
                                 holds no pairing with"
                            );
                            let _ = refusals.send(DialRefusal::Forgotten {
                                handle,
                                fingerprint: fp,
                                addr,
                            });
                        }
                        TrustPrompt::Offer { addr, fp }
                            if matches!(e, LanMouseConnectionError::RefusedByPeer) =>
                        {
                            log::warn!("client {handle}: {addr} ({fp}) refused this machine");
                            let _ = refusals.send(DialRefusal::RefusedByPeer {
                                handle,
                                fingerprint: fp,
                                addr,
                            });
                        }
                        TrustPrompt::Offer { addr, fp } => {
                            log::warn!(
                                "client {handle}: {addr} answered with fingerprint {fp}, \
                                 which is not trust — prompting to trust it"
                            );
                            // Hand it to the service, which checks it against
                            // the allowlist and raises a ConnectionAttempt if it
                            // really is untrusted. Filtering lives there because
                            // that is where the allowlist lives.
                            // keep the addr: the user typed an address and
                            // needs to see WHICH one answered (#93)
                            let _ = refusals.send(DialRefusal::Untrusted {
                                fingerprint: fp,
                                addr,
                            });
                        }
                        TrustPrompt::Conflict => {
                            log::error!(
                                "client {handle}: the addresses for this device answered \
                                 with DIFFERENT identities, so hops will not offer to \
                                 trust any of them. This is what a spoofed record, a \
                                 stale DHCP lease, or two machines sharing a name looks \
                                 like. Seen: {}",
                                seen.iter()
                                    .map(|(a, f)| format!("{a} -> {f}"))
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            );
                            let _ = refusals.send(DialRefusal::Conflict { handle, seen });
                        }
                    },
                }
                return Err(e);
            }
        };
        // A machine mid-pairing: compare the number on this connection, and
        // take it as the link only once both machines confirmed. Nothing is
        // opened, listed or read before that, and the dial stays in
        // `connecting`, so a crossing meanwhile opens no second connection.
        let (link, greeted) = match landed {
            Landed::Link(link) => (link, None),
            Landed::Pairing { conn, fingerprint } => {
                let ours = transport::fingerprint_of(&identity.cert);
                // A pairing that ends on the other machine's dial leaves
                // this one unpinned: the machine it reached, which signed
                // for its certificate to get this far, is recorded as a
                // refused dial's is (#257).
                if client_manager.targets(handle, addr) {
                    client_manager.set_answered_as(handle, Some((addr, fingerprint.clone())));
                }
                let confirmed = if client_manager.targets(handle, addr)
                    && client_manager.is_on(handle)
                {
                    let answer =
                        crate::pairing::Answer::here(&trust.read().expect("lock"), &fingerprint);
                    crate::pairing::as_adding(
                        &pairings,
                        &conn,
                        &ours,
                        &fingerprint,
                        addr,
                        handle,
                        &client_manager,
                        answer,
                    )
                    .await
                } else {
                    conn.close(0u32.into(), b"stale dial");
                    None
                };
                let Some(confirmed) = confirmed else {
                    connecting.lock().await.remove(&handle);
                    // The receiver checks our certificate after our half of
                    // the handshake, so a machine that has not approved this
                    // one ends the connection before any number, as it ends a
                    // link that looked open (#171).
                    let refused = conn
                        .close_reason()
                        .and_then(|e| refusal(&e, handle, fingerprint.clone(), addr));
                    if let Some(refused) = refused {
                        log::warn!("client {handle}: {addr} ({fingerprint}) refused this machine");
                        let _ = refusals.send(refused);
                        return Err(LanMouseConnectionError::RefusedByPeer);
                    }
                    return Err(LanMouseConnectionError::NotConnected);
                };
                let link = PeerLink {
                    conn,
                    send: Arc::new(Mutex::new(confirmed.send)),
                    fingerprint,
                    handle,
                    dialled_in: false,
                    serial: next_link_serial(),
                };
                (link, Some((confirmed.recv, confirmed.commit)))
            }
        };
        // The device can have been deleted, re-addressed or replaced by a
        // reload while the handshake ran. Then this link is not its link, and
        // what it proved is not its identity: write nothing, keep nothing.
        // Checked and recorded under the connection lock, so nothing can
        // change the device between the check and the writes.
        let mut open = conns.lock().await;
        if !client_manager.targets(handle, addr) {
            drop(open);
            log::info!(
                "client {handle}: the dial to {addr} finished after the device was \
                 removed or re-addressed; closing it"
            );
            link.conn.close(0u32.into(), b"stale dial");
            connecting.lock().await.remove(&handle);
            return Err(LanMouseConnectionError::NotConnected);
        }
        // Switched off while the handshake ran: a device that is off holds
        // no link (#218), and switching it off closed only the links already
        // open.
        if !client_manager.is_on(handle) {
            drop(open);
            log::info!(
                "client {handle}: the dial to {addr} finished after the device was \
                 switched off; closing it"
            );
            link.conn.close(0u32.into(), b"switched off");
            connecting.lock().await.remove(&handle);
            return Err(LanMouseConnectionError::NotConnected);
        }
        // Its machine dialled in to be driven while this dial ran (#15): one
        // link per device, and the first one up keeps it.
        if client_manager
            .active_addr(handle)
            .is_some_and(|a| open.contains_key(&a))
        {
            drop(open);
            log::info!(
                "client {handle}: a link to it came up while dialling {addr}; closing this one"
            );
            link.conn.close(0u32.into(), b"already linked");
            connecting.lock().await.remove(&handle);
            return Err(LanMouseConnectionError::NotConnected);
        }
        // Stamp the receiver's leaf-cert fingerprint from THIS connection — the
        // pin identity + the key the frontend uses to correlate this client with
        // its authorized_fingerprints entry. Only overwrite on a real read: a
        // None from an accepted handshake (shouldn't happen) must NOT wipe a good
        // prior pin — that would fail OPEN on the next dial.
        match peer_fingerprint(&link.conn) {
            Some(fp) => match client_manager.pin(handle, fp.clone()) {
                Ok(is_new) => {
                    log::info!("client {handle} receiver fingerprint: {fp}");
                    // persist it so the device view can join from a cold start
                    if is_new {
                        let _ = persist_tx.send(handle);
                    }
                }
                // Pinned meanwhile, by its machine's dial-in, to another
                // machine than the one this dial reached (#257): the dial
                // began unpinned, so nothing compared them yet.
                Err(crate::client::PinRefused::PinnedElsewhere(pin)) => {
                    drop(open);
                    log::warn!(
                        "client {handle}: {addr} is {fp}, and the device was pinned to {pin} \
                         while dialling it; closing this link"
                    );
                    link.conn.close(0u32.into(), b"fingerprint mismatch");
                    connecting.lock().await.remove(&handle);
                    return Err(LanMouseConnectionError::FingerprintMismatch);
                }
                // One device per machine (#12): this machine is another
                // device's, so this device pins nothing and keeps no link.
                Err(crate::client::PinRefused::Dialled(other)) => {
                    drop(open);
                    log::warn!(
                        "client {handle}: {addr} is {fp}, the machine client {other} \
                         already dials; closing this link"
                    );
                    link.conn.close(0u32.into(), b"already added");
                    connecting.lock().await.remove(&handle);
                    return Err(LanMouseConnectionError::NotConnected);
                }
            },
            None => log::warn!(
                "client {handle}: connected but could not read the receiver's \
                 leaf-cert fingerprint; keeping any prior pin"
            ),
        }
        // Paired on this connection, and the person here did not choose this
        // machine to control that one (#220): pinned above, so the device
        // shows as that machine, and closed, carrying nothing.
        if greeted.is_some() && !trust.read().expect("lock").we_may_drive(&link.fingerprint) {
            drop(open);
            log::info!(
                "client {handle}: paired with {}, which this machine does not control; \
                 closing the pairing connection",
                link.fingerprint
            );
            link.conn.close(0u32.into(), b"paired");
            connecting.lock().await.remove(&handle);
            return Err(LanMouseConnectionError::NotConnected);
        }
        log::info!("client ({handle}) connected @ {addr}");
        client_manager.set_active_addr(handle, Some(addr));
        // The machine answers for this device again, so it holds a pairing
        // with this one: whatever its last refusal said no longer holds.
        if client_manager.set_removed_by_peer(handle, false) {
            let _ = state_tx.send(handle);
        }
        open.insert(addr, link.clone());
        drop(open);
        connecting.lock().await.remove(&handle);
        run_link(
            Session {
                client_manager,
                conns,
                recv_tx: tx,
                ping_response,
                trust,
                clipboard_in,
                refusals,
                state_tx,
            },
            handle,
            addr,
            link,
            greeted,
        )
        .await;
        return Ok(());
    }
    connecting.lock().await.remove(&handle);
    Err(LanMouseConnectionError::NotConnected)
}

/// What a link to a machine this one drives needs once it is up, whichever
/// machine dialled it (#15).
#[derive(Clone)]
struct Session {
    client_manager: ClientManager,
    conns: Rc<Mutex<HashMap<SocketAddr, PeerLink>>>,
    recv_tx: Sender<Heard>,
    ping_response: Rc<RefCell<HashSet<SocketAddr>>>,
    trust: Trust,
    clipboard_in: Sender<PeerClipboard>,
    refusals: Sender<DialRefusal>,
    state_tx: Sender<ClientHandle>,
}

/// Greet the machine at the other end of `link`, recorded as `handle`'s
/// link at `addr`, and start its ping and receive tasks. The same for a link
/// this machine dialled and for one its peer dialled to be driven (#15): once
/// up, a link is driven the same way whoever opened it.
async fn run_link(
    session: Session,
    handle: ClientHandle,
    addr: SocketAddr,
    link: PeerLink,
    greeted: Option<(RecvStream, [u8; 8])>,
) {
    let Session {
        client_manager,
        conns,
        recv_tx: tx,
        ping_response,
        trust,
        clipboard_in,
        refusals,
        state_tx,
    } = session;

    // Best-effort version + capability handshake (see ProtoEvent::Hello and
    // ProtoEvent::Capability docs). Both writes share the one send guard so
    // the ping_pong task (spawned just below) can't wedge a Ping between
    // them — the peer observes Hello then Capability, in order. A link that
    // paired sent both as its confirmation, and has the answer's build.
    let recv = match greeted {
        Some((recv, commit)) => {
            client_manager.set_peer_commit(handle, Some(commit));
            let _ = state_tx.send(handle);
            Some(recv)
        }
        None => None,
    };
    if recv.is_none() {
        let mut send = link.send.lock().await;
        if let Err(e) = transport::write_frame(
            &mut send,
            ProtoEvent::Hello {
                commit: local_commit(),
            },
        )
        .await
        {
            log::debug!("hello send to {addr} failed: {e}");
        }
        if let Err(e) = transport::write_frame(
            &mut send,
            ProtoEvent::Capability {
                flags: local_caps(),
            },
        )
        .await
        {
            log::debug!("capability send to {addr} failed: {e}");
        }
    }

    spawn_local(ping_pong(
        client_manager.clone(),
        handle,
        addr,
        link.clone(),
        conns.clone(),
        ping_response.clone(),
        state_tx.clone(),
    ));
    let clipboard = ClipboardInlet {
        from: link.fingerprint.clone(),
        dialled_for: Some(handle),
        trust,
        tx: clipboard_in,
    };
    spawn_local(receive_loop(
        client_manager,
        handle,
        addr,
        link,
        conns,
        tx,
        ping_response.clone(),
        clipboard,
        state_tx,
        recv,
        refusals,
    ));
}

async fn ping_pong(
    client_manager: ClientManager,
    handle: ClientHandle,
    addr: SocketAddr,
    link: PeerLink,
    conns: Rc<Mutex<HashMap<SocketAddr, PeerLink>>>,
    ping_response: Rc<RefCell<HashSet<SocketAddr>>>,
    state_tx: Sender<ClientHandle>,
) {
    loop {
        // send 4 pings, at least one must be answered
        for _ in 0..4 {
            let result = {
                let mut send = link.send.lock().await;
                transport::write_frame(&mut send, ProtoEvent::Ping).await
            };
            if let Err(e) = result {
                log::warn!("{addr}: send error `{e}`, closing connection");
                disconnect(
                    &client_manager,
                    handle,
                    addr,
                    Some(&link.conn),
                    &conns,
                    &state_tx,
                )
                .await;
                return;
            }
            log::trace!("PING >->->->->- {addr}");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }

        // Liveness is QUIC's job now (keep-alive + idle timeout). A missed pong
        // under load — e.g. the Pong head-of-line-blocked behind input on the
        // shared reliable stream — must NOT tear down the connection; that false
        // teardown was triggering release_held and the stuck-key cascade. We
        // keep pinging only to refresh the Pong's emulation-enabled bit; a truly
        // dead link surfaces as a write error above (and a read error in the
        // receive loop).
        let _ = ping_response.borrow_mut().remove(&addr);
    }
}

// Eight parameters because a dial needs the whole peer context and there is no
// object that carries it. That object is the lease work; grouping them into an
// ad-hoc struct here would be moved again in a month.
#[allow(clippy::too_many_arguments)]
async fn receive_loop(
    client_manager: ClientManager,
    handle: ClientHandle,
    addr: SocketAddr,
    link: PeerLink,
    conns: Rc<Mutex<HashMap<SocketAddr, PeerLink>>>,
    tx: Sender<Heard>,
    ping_response: Rc<RefCell<HashSet<SocketAddr>>>,
    clipboard: ClipboardInlet,
    state_tx: Sender<ClientHandle>,
    // The receiver's stream, when pairing already accepted it.
    recv: Option<RecvStream>,
    refusals: Sender<DialRefusal>,
) {
    // the peer's reliable inbound stream (their uni stream to us)
    let accepted = match recv {
        Some(recv) => Ok(recv),
        None => link.conn.accept_uni().await,
    };
    let mut recv = match accepted {
        Ok(recv) => recv,
        Err(e) => {
            log::warn!("{addr}: no inbound stream: {e}");
            // The receiver checks our certificate after our half of the
            // handshake, so its refusal ends a link that looked open. It
            // opens its stream only for a machine it admitted.
            if let Some(refused) = refusal(&e, handle, link.fingerprint.clone(), addr) {
                let _ = refusals.send(refused);
            }
            told_removed(&link, handle, &refusals);
            disconnect(
                &client_manager,
                handle,
                addr,
                Some(&link.conn),
                &conns,
                &state_tx,
            )
            .await;
            return;
        }
    };
    // The reply stream above is accepted first (opened at connection setup);
    // clipboard transfers ride the subsequent uni streams on this connection.
    spawn_local(transport::clipboard_accept_loop(
        link.conn.clone(),
        addr,
        clipboard,
    ));
    loop {
        match transport::read_frame(&mut recv).await {
            Ok(Some(event)) => {
                log::trace!("{addr} <==<==<== {event}");
                match event {
                    ProtoEvent::Pong(b) => {
                        client_manager.set_active_addr(handle, Some(addr));
                        let first = !client_manager.answered(handle);
                        // Only on a change: pongs are about 2/s per client, and
                        // the frontend needs to hear when the answer differs,
                        // not that it was asked again.
                        if client_manager.answered_ping(handle, b) {
                            let _ = state_tx.send(handle);
                        }
                        ping_response.borrow_mut().insert(addr);
                        // The first answer on this link is the one a
                        // crossing may be waiting for (capture).
                        if first {
                            let _ = tx.send((handle, ProtoEvent::Pong(b), link.serial));
                        }
                    }
                    ProtoEvent::Hello { commit } => {
                        client_manager.set_peer_commit(handle, Some(commit));
                        // One per connection, and it is the build the row shows.
                        let _ = state_tx.send(handle);
                    }
                    ProtoEvent::Capability { flags } => {
                        client_manager.set_peer_caps(handle, Some(flags));
                        let _ = state_tx.send(handle);
                    }
                    event => {
                        let _ = tx.send((handle, event, link.serial));
                    }
                }
            }
            // clean stream end
            Ok(None) => break,
            // unknown/forward-compat event: framing is intact, keep going
            Err(transport::FrameError::Protocol(e)) => {
                log::debug!("ignoring undecodable event from {addr}: {e}")
            }
            // anything else means the stream is dead/desynced
            Err(e) => {
                log::warn!("{addr}: recv error: {e}");
                break;
            }
        }
    }
    told_removed(&link, handle, &refusals);
    disconnect(
        &client_manager,
        handle,
        addr,
        Some(&link.conn),
        &conns,
        &state_tx,
    )
    .await;
}

/// Say so when the receiver closed `link` because it removed this machine
/// (#184). Read before this side closes the link, which would otherwise be the
/// reason recorded.
fn told_removed(link: &PeerLink, handle: ClientHandle, refusals: &Sender<DialRefusal>) {
    if link
        .conn
        .close_reason()
        .is_some_and(|e| transport::closed_as_removed(&e))
    {
        log::info!(
            "client {handle}: {} closed its link: it removed this machine",
            link.fingerprint
        );
        let _ = refusals.send(DialRefusal::RemovedBy {
            handle,
            fingerprint: link.fingerprint.clone(),
        });
    }
}

/// Force-closes outgoing sessions when we revoke trust in the receiver.
///
/// The mirror of `listen::ConnRevoker`: our own dial is authenticated once, at
/// handshake, so revoking a receiver we are actively driving must also tear the
/// session down — otherwise we keep sending it input we no longer trust it to
/// receive.
#[derive(Clone)]
pub(crate) struct OutboundRevoker {
    conns: Rc<Mutex<HashMap<SocketAddr, PeerLink>>>,
    client_manager: ClientManager,
    state_tx: Sender<ClientHandle>,
    trust: Trust,
}

impl OutboundRevoker {
    /// Close every link whose receiver proved `fingerprint`. Returns how many.
    ///
    /// By the link's own certificate, not by which device points at it: the
    /// device may already be deleted, re-addressed or replaced by a reload
    /// when this runs, and a lookup through it then closes nothing.
    pub(crate) async fn close_fingerprint(&self, fingerprint: &str) -> usize {
        let addrs: Vec<SocketAddr> = self
            .conns
            .lock()
            .await
            .iter()
            .filter(|(_, link)| link.fingerprint == fingerprint)
            .map(|(addr, _)| *addr)
            .collect();
        let mut closed = 0;
        for addr in addrs {
            if self.close_addr(addr).await {
                closed += 1;
            }
        }
        closed
    }

    /// Close every link that is the device `handle`'s: each one dialled for
    /// it, and each one whose receiver proved `pin`, the machine it is pinned
    /// to. Returns how many.
    ///
    /// Both, because renaming or re-addressing a device while its link is up
    /// clears its address until the next answer and leaves the link open
    /// (#218), and a device whose machine was revoked has no pin.
    pub(crate) async fn close_device(&self, handle: ClientHandle, pin: Option<&str>) -> usize {
        let addrs: Vec<SocketAddr> = self
            .conns
            .lock()
            .await
            .iter()
            .filter(|(_, link)| link.handle == handle || pin == Some(link.fingerprint.as_str()))
            .map(|(addr, _)| *addr)
            .collect();
        let mut closed = 0;
        for addr in addrs {
            if self.close_addr(addr).await {
                closed += 1;
            }
        }
        closed
    }

    /// Close the link open to `addr`, if there is one, and clear it from any
    /// device still recorded as connected there. Returns whether one was open.
    ///
    /// A receiver this machine no longer holds any pairing with is told so as
    /// the link closes ([`transport::REMOVED`], #184). The first close is the
    /// one QUIC sends, so it is made here, before `disconnect` closes it again.
    pub(crate) async fn close_addr(&self, addr: SocketAddr) -> bool {
        let open = match self.conns.lock().await.get(&addr) {
            Some(link) => {
                let reason = transport::close_reason(&self.trust, &link.fingerprint, b"bye");
                link.conn.close(0u32.into(), reason);
                true
            }
            None => false,
        };
        let handles = self.client_manager.handles_at(addr);
        if handles.is_empty() {
            if let Some(link) = self.conns.lock().await.remove(&addr) {
                link.conn.close(0u32.into(), b"bye");
            }
        }
        for handle in handles {
            disconnect(
                &self.client_manager,
                handle,
                addr,
                None,
                &self.conns,
                &self.state_tx,
            )
            .await;
        }
        open
    }
}

/// End `handle`'s link at `addr`, clear what it said about the peer, and tell
/// the service the client's state changed, so the frontend shows it down.
///
/// `ended` is the link whose end this is, when the caller holds one. Its
/// ping and receive tasks find it ended some time after it closed, and by
/// then the device can hold a newer link to the same address, dialled when
/// it was switched back on: that one is not theirs to end. `None` ends
/// whatever link is open at `addr`.
async fn disconnect(
    client_manager: &ClientManager,
    handle: ClientHandle,
    addr: SocketAddr,
    ended: Option<&Connection>,
    conns: &Mutex<HashMap<SocketAddr, PeerLink>>,
    state_tx: &Sender<ClientHandle>,
) {
    let removed = {
        let mut open = conns.lock().await;
        let newer = match (open.get(&addr), ended) {
            (Some(open), Some(ended)) if open.conn.stable_id() != ended.stable_id() => {
                Some(open.handle)
            }
            _ => None,
        };
        match newer {
            Some(newer) => {
                if let Some(ended) = ended {
                    ended.close(0u32.into(), b"bye");
                }
                if newer == handle {
                    log::debug!("client ({handle}) @ {addr}: an ended link, and a newer one is up");
                    return;
                }
                false
            }
            None => match open.remove(&addr) {
                Some(link) => {
                    link.conn.close(0u32.into(), b"bye");
                    true
                }
                None => false,
            },
        }
    };
    log::warn!("client ({handle}) @ {addr} connection closed");
    // The device's link is another one by now: a link its machine dialled
    // again replaced this one (#15). What the device shows is that link's.
    if client_manager
        .active_addr(handle)
        .is_some_and(|current| current != addr)
    {
        return;
    }
    let was_up = client_manager.active_addr(handle).is_some();
    client_manager.set_active_addr(handle, None);
    // `alive` is only ever SET from the pong path, so without clearing it here
    // the dot stays green after a real disconnect — the device list telling the
    // user a dead peer is up. Every other per-connection value is cleared below;
    // this one was simply missed.
    let alive_changed = client_manager.set_alive(handle, false);
    client_manager.set_peer_commit(handle, None);
    client_manager.set_peer_caps(handle, None);
    // NB: peer_fingerprint is deliberately NOT cleared here — it's the client's
    // last-known identity (process-local), used to pin the reconnect dial + join
    // the device view, not a per-connection value. It's cleared only when trust
    // in it is revoked (remove_authorized_key): a new address or hostname keeps
    // it (#99).
    //
    // Clearing is not enough: the frontend shows the state it was last sent,
    // so a link that went down without a word kept its dot green (#34). Not
    // on `alive` alone either, which a peer refusing input already had
    // false: that device would keep showing as up and refusing. The link's
    // receive loop and ping task both end up here, and the second finds
    // nothing left to change.
    if removed || was_up || alive_changed {
        let _ = state_tx.send(handle);
    }
    let active: Vec<SocketAddr> = conns.lock().await.keys().copied().collect();
    log::info!("active connections: {active:?}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Identity;
    use quinn::Endpoint;
    use quinn::crypto::rustls::QuicServerConfig;

    use std::sync::RwLock;

    fn identity() -> Identity {
        let key_pair = rcgen::KeyPair::generate().expect("keypair");
        let mut params = rcgen::CertificateParams::new(vec!["grabbr".to_owned()]).expect("params");
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "grabbr-hop");
        let cert = params.self_signed(&key_pair).expect("self signed");
        Identity {
            cert: cert.der().clone(),
            key: rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialize_der())
                .expect("key der"),
        }
    }

    /// A server that accepts anyone — we are testing the CLIENT's verification of
    /// the SERVER, so client auth is deliberately not required here.
    fn open_server(server: &Identity) -> quinn::ServerConfig {
        let mut crypto = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![server.cert.clone()], server.key.clone_key())
            .expect("server cert");
        crypto.alpn_protocols = vec![transport::ALPN.to_vec()];
        quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(crypto).expect("quic server"),
        ))
    }

    async fn dials_ok(endpoint: &Endpoint, addr: SocketAddr) -> bool {
        let Ok(connecting) = endpoint.connect(addr, "grabbr") else {
            return false;
        };
        match tokio::time::timeout(Duration::from_secs(5), connecting).await {
            Ok(Ok(conn)) => {
                // a rejected SERVER cert surfaces as the connection dying, not as
                // connect() erroring — so test survival, not the initial future
                let survived = tokio::time::timeout(Duration::from_millis(1500), conn.closed())
                    .await
                    .is_err();
                conn.close(0u32.into(), b"done");
                survived
            }
            _ => false,
        }
    }

    /// Two dials in flight at once must each learn THEIR OWN receiver's
    /// fingerprint. The slot is written by the TLS verifier and read by the
    /// failing dial's error path to raise the trust prompt, so a single
    /// process-wide slot (what this replaced) let one dial overwrite another's —
    /// losing the prompt, or offering to trust the wrong machine.
    #[test]
    fn concurrent_dials_keep_their_own_observed_fingerprint() {
        transport::install_crypto_provider();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async {
            let client = identity();
            // trust NEITHER receiver, so both handshakes are rejected and both
            // verifiers record what they saw
            let empty: Trust = Arc::new(RwLock::new(
                crate::trust::TrustStore::new(&transport::fingerprint_of(&client.cert), 0)
                    .expect("our fingerprint"),
            ));

            let mut addrs = vec![];
            let mut fps = vec![];
            for _ in 0..2 {
                let server = identity();
                fps.push(transport::fingerprint_of(&server.cert));
                let ep =
                    Endpoint::server(open_server(&server), "127.0.0.1:0".parse().expect("addr"))
                        .expect("server endpoint");
                addrs.push(ep.local_addr().expect("local addr"));
                spawn_local(async move {
                    while let Some(incoming) = ep.accept().await {
                        spawn_local(async move {
                            let _ = incoming.await;
                        });
                    }
                });
            }

            let client_ep =
                Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("client endpoint");

            // one slot per dial — this is the fix
            let slots: Vec<Arc<StdMutex<Option<String>>>> =
                (0..2).map(|_| Arc::new(StdMutex::new(None))).collect();
            let cfgs: Vec<ClientConfig> = slots
                .iter()
                .map(|s| client_config(&client, empty.clone(), s.clone()))
                .collect();

            // genuinely concurrent
            let _ = tokio::join!(
                connect(
                    client_ep.clone(),
                    cfgs[0].clone(),
                    addrs[0],
                    None,
                    empty.clone(),
                    0,
                ),
                connect(
                    client_ep.clone(),
                    cfgs[1].clone(),
                    addrs[1],
                    None,
                    empty.clone(),
                    0,
                ),
            );

            for (i, slot) in slots.iter().enumerate() {
                let seen = slot.lock().expect("lock").clone();
                assert_eq!(
                    seen.as_deref(),
                    Some(fps[i].as_str()),
                    "dial {i} must observe ITS OWN receiver — a shared slot would \
                     leave both holding whichever handshake finished last"
                );
            }
        });
    }

    /// A peer that stops reading its input stream must NOT be able to freeze the
    /// sender's capture task.
    ///
    /// That task is the sole consumer of `capture.next()`, and it awaits this
    /// write inline. Unbounded, a hostile peer advertising a tiny stream receive
    /// window pends the write within milliseconds, the user's own input stops
    /// being drained, and on macOS the event tap blocks behind a 32-slot channel
    /// until the kernel disables it — with the re-enable path inside the blocked
    /// callback, so capture is then silently and permanently gone (#64).
    ///
    /// The hostile peer here is one line: a server whose `stream_receive_window`
    /// is 64 bytes. That is the attack as issue #64 describes it, not an
    /// approximation of it.
    #[test]
    fn a_peer_that_stops_reading_cannot_pin_the_sender() {
        transport::install_crypto_provider();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async {
            let server = identity();

            // A hostile receiver: accepts the connection, advertises almost no
            // stream credit, and NEVER reads.
            let mut cfg = open_server(&server);
            let mut tc = quinn::TransportConfig::default();
            tc.stream_receive_window(64u32.into());
            cfg.transport_config(Arc::new(tc));

            let ep = Endpoint::server(cfg, "127.0.0.1:0".parse().expect("addr"))
                .expect("server endpoint");
            let addr = ep.local_addr().expect("local addr");
            spawn_local(async move {
                while let Some(incoming) = ep.accept().await {
                    spawn_local(async move {
                        // accept, then deliberately never read a byte
                        if let Ok(conn) = incoming.await {
                            std::future::pending::<()>().await;
                            drop(conn);
                        }
                    });
                }
            });

            let client = identity();
            // The OUTBOUND half: we may drive this receiver. Deliberately not
            // the inbound one — that is the distinction the flat map could not
            // express.
            let trusted: Trust = Arc::new(RwLock::new({
                let mut st =
                    crate::trust::TrustStore::new(&transport::fingerprint_of(&client.cert), 0)
                        .expect("our fingerprint");
                st.issue_confirmed(
                    &transport::fingerprint_of(&server.cert),
                    "hostile",
                    crate::trust::Caps::OUTBOUND,
                )
                .expect("issue");
                st
            }));
            let observed = Arc::new(StdMutex::new(None));
            let client_ep =
                Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("client endpoint");
            let cfg = client_config(&client, trusted, observed);
            let conn = client_ep
                .connect_with(cfg, addr, "grabbr")
                .expect("connect")
                .await
                .expect("handshake");
            let mut send = conn.open_uni().await.expect("open uni");

            // Write until the peer's credit runs out. Every write is bounded, so
            // this must terminate; unbounded, the first stalled write never
            // returns and this test hangs forever — which is the bug.
            let started = tokio::time::Instant::now();
            let mut stalled = false;
            for _ in 0..2000 {
                let r = tokio::time::timeout(
                    transport::INPUT_SEND_TIMEOUT,
                    transport::write_frame(&mut send, ProtoEvent::Ping),
                )
                .await;
                if r.is_err() {
                    stalled = true;
                    break;
                }
                if r.expect("timeout").is_err() {
                    break;
                }
            }
            let elapsed = started.elapsed();

            assert!(
                stalled,
                "a peer advertising 64 bytes of credit and never reading must stall \
                 the send — if it did not, this test is not exercising #64"
            );
            assert!(
                elapsed < transport::INPUT_SEND_TIMEOUT * 8,
                "the stall must be REAPED, not merely survived: {elapsed:?}"
            );
            conn.close(0u32.into(), b"done");
        });
    }

    /// The runtime test above proves the stall is real and that the timeout reaps
    /// it. This proves the SEND PATH ACTUALLY USES IT — the wiring, which no
    /// runtime test here reaches without standing up a full `LanMouseConnection`.
    #[test]
    fn the_input_send_path_is_bounded() {
        let src = include_str!("connect.rs");
        let start = src
            .find("pub(crate) async fn send(")
            .expect("send() must exist; if it was renamed, update this guard");
        let rest = &src[start..];
        let end = rest[1..]
            .find("\n    pub(crate) async fn ")
            .or_else(|| rest[1..].find("\n    async fn "))
            .map(|i| i + 1)
            .unwrap_or(rest.len());
        let body: String = rest[..end]
            .lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");
        // The WRAPPING, not a mention: the constant also appears in the log line
        // for the timeout arm, so `contains("INPUT_SEND_TIMEOUT")` passes even
        // with the bound removed. That false pass is why this is spelled out.
        assert!(
            body.contains("timeout(transport::INPUT_SEND_TIMEOUT"),
            "the input send must be WRAPPED in `timeout(transport::INPUT_SEND_TIMEOUT, ..)`. \
             Unbounded, a peer that stops reading freezes the capture task that drains \
             THIS machine's input, and on macOS the event tap dies with it — issue #64."
        );
    }

    // LEDGER T22 | class S | source text | pair: a_peer_that_stops_reading_cannot_pin_the_sender
    /// The same wiring for `send_to`, which carries the frames that end a visit
    /// from the same capture task, so an unbounded write there freezes it too.
    #[test]
    fn the_leave_send_path_is_bounded() {
        let src = include_str!("connect.rs");
        let src = src.split("\n#[cfg(test)]").next().unwrap_or(src);
        let start = src
            .find("pub(crate) async fn send_to(")
            .expect("send_to() must exist; if it was renamed, update this guard");
        let rest = &src[start..];
        let end = rest[1..]
            .find("\n    pub(crate) async fn ")
            .or_else(|| rest[1..].find("\n    async fn "))
            .map(|i| i + 1)
            .unwrap_or(rest.len());
        let body: String = rest[..end]
            .lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            body.contains("timeout(transport::INPUT_SEND_TIMEOUT"),
            "send_to must be WRAPPED in `timeout(transport::INPUT_SEND_TIMEOUT, ..)`, \
             like send: it runs on the capture task that drains this machine's input \
             (issue #64)."
        );
    }

    /// A sender dialled into a receiver that records every frame it is sent.
    struct Recorded {
        conn: LanMouseConnection,
        handle: ClientHandle,
        trust: Trust,
        receiver: String,
        addr: SocketAddr,
        frames: Rc<RefCell<Vec<ProtoEvent>>>,
    }

    /// `ProtoEvent` has no equality. An input frame is compared by its event,
    /// since its text no longer says which key (#117); any other by its text.
    fn same(a: &ProtoEvent, b: &ProtoEvent) -> bool {
        match (a, b) {
            (ProtoEvent::Input(a), ProtoEvent::Input(b)) => a == b,
            (ProtoEvent::Input(_), _) | (_, ProtoEvent::Input(_)) => false,
            _ => a.to_string() == b.to_string(),
        }
    }

    fn key(key: u32, state: u8) -> ProtoEvent {
        ProtoEvent::Input(input_event::Event::Keyboard(
            input_event::KeyboardEvent::Key {
                time: 0,
                key,
                state,
            },
        ))
    }

    async fn sender_to_a_recording_receiver() -> Recorded {
        let server = identity();
        let receiver = transport::fingerprint_of(&server.cert);
        let ep = Endpoint::server(open_server(&server), "127.0.0.1:0".parse().expect("addr"))
            .expect("server endpoint");
        let addr = ep.local_addr().expect("local addr");
        let frames: Rc<RefCell<Vec<ProtoEvent>>> = Default::default();
        let heard = frames.clone();
        spawn_local(async move {
            while let Some(incoming) = ep.accept().await {
                let heard = heard.clone();
                spawn_local(async move {
                    let Ok(conn) = incoming.await else { return };
                    let Ok(mut recv) = conn.accept_uni().await else {
                        return;
                    };
                    while let Ok(Some(frame)) = transport::read_frame(&mut recv).await {
                        heard.borrow_mut().push(frame);
                    }
                });
            }
        });

        let client = Arc::new(identity());
        let trust: Trust = Arc::new(RwLock::new({
            let mut st = crate::trust::TrustStore::new(&transport::fingerprint_of(&client.cert), 0)
                .expect("our fingerprint");
            st.issue_confirmed(&receiver, "receiver", crate::trust::Caps::OUTBOUND)
                .expect("issue");
            st
        }));
        let (clip_tx, _) = channel();
        let (refusals, _) = channel();
        let (persist_tx, _) = channel();
        let (state_tx, _) = channel();
        let conn = LanMouseConnection::new(
            client.clone(),
            ClientManager::default(),
            trust.clone(),
            clip_tx,
            refusals,
            persist_tx,
            state_tx,
        )
        .expect("connection");
        let cfg = client_config(&client, trust.clone(), Arc::new(StdMutex::new(None)));
        let handle = conn.client_manager.add_client();
        let (link, addr) = connect(
            conn.endpoint.clone(),
            cfg,
            addr,
            None,
            trust.clone(),
            handle,
        )
        .await
        .expect("a permitted receiver is dialled");
        let Landed::Link(link) = link else {
            panic!("a receiver this machine may drive landed as a pairing");
        };
        conn.conns.lock().await.insert(addr, link);
        conn.client_manager.set_active_addr(handle, Some(addr));
        conn.client_manager.set_alive(handle, true);
        Recorded {
            conn,
            handle,
            trust,
            receiver,
            addr,
            frames,
        }
    }

    impl Recorded {
        async fn heard(&self, frame: ProtoEvent) -> bool {
            for _ in 0..100 {
                if self.frames.borrow().iter().any(|f| same(f, &frame)) {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            false
        }
    }

    fn local(test: impl std::future::Future<Output = ()>) {
        transport::install_crypto_provider();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        tokio::task::LocalSet::new().block_on(&rt, test);
    }

    /// Once this machine may no longer drive a receiver, no input reaches it
    /// and the link is closed, even though the link was open before (#156).
    #[test]
    fn a_receiver_we_may_no_longer_drive_is_sent_no_input() {
        local(async {
            let r = sender_to_a_recording_receiver().await;
            r.conn.send(key(30, 1), r.handle).await.expect("sent");
            assert!(r.heard(key(30, 1)).await, "a permitted receiver gets input");

            r.trust.write().expect("lock").forget(&r.receiver);
            let refused = r.conn.send(key(48, 1), r.handle).await;

            assert!(
                matches!(refused, Err(LanMouseConnectionError::NotPermitted)),
                "sending to a receiver we may no longer drive returned {refused:?}"
            );
            assert!(
                !r.heard(key(48, 1)).await,
                "a key reached a receiver this machine may no longer drive"
            );
            assert!(
                !r.conn.conns.lock().await.contains_key(&r.addr),
                "the link to a receiver we may no longer drive was left open"
            );
        });
    }

    // LEDGER T259f | class B | 1 return value: Machines::of on a device with a live link, then without one
    /// A device is the machine its link proved, whatever it is pinned to,
    /// and the machine it is pinned to once it has no link (#259). Both the
    /// permission to drive it and its edge are asked of that one machine.
    #[test]
    fn a_device_is_the_machine_its_link_proved_and_else_its_pin() {
        local(async {
            let r = sender_to_a_recording_receiver().await;
            let machines = r.conn.machines();
            let pinned_elsewhere = "ab".repeat(32);
            let unpinned = machines.of(r.handle).await;
            r.conn
                .client_manager
                .set_peer_fingerprint(r.handle, Some(pinned_elsewhere.clone()));
            let pinned = machines.of(r.handle).await;
            r.conn.client_manager.set_active_addr(r.handle, None);
            let unlinked = machines.of(r.handle).await;
            assert_eq!(
                (unpinned, pinned, unlinked),
                (
                    Some(r.receiver.clone()),
                    Some(r.receiver.clone()),
                    Some(pinned_elsewhere),
                ),
                "(linked and unpinned, linked and pinned to another machine, pinned \
                 with no link): which machine the device is"
            );
        });
    }

    /// Letting go still reaches a receiver this machine may no longer drive,
    /// so nothing stays held over there; anything else is refused.
    #[test]
    fn letting_go_still_reaches_a_receiver_we_may_no_longer_drive() {
        local(async {
            let r = sender_to_a_recording_receiver().await;
            r.trust.write().expect("lock").forget(&r.receiver);

            for frame in [key(30, 0), ProtoEvent::Leave(0)] {
                r.conn
                    .send_to(frame, r.handle, r.addr)
                    .await
                    .expect("a release is sent");
                assert!(
                    r.heard(frame).await,
                    "{frame} did not reach the receiver, so what it releases stays held"
                );
            }
            let refused = r.conn.send_to(key(48, 1), r.handle, r.addr).await;
            assert!(
                matches!(refused, Err(LanMouseConnectionError::NotPermitted)),
                "a key-down to a receiver we may no longer drive returned {refused:?}"
            );
            assert!(
                !r.heard(key(48, 1)).await,
                "a key-down reached a receiver this machine may no longer drive"
            );
        });
    }

    /// Permission withdrawn between the handshake and the first frame: no
    /// stream is opened, so nothing at all is sent.
    #[test]
    fn permission_withdrawn_during_the_handshake_opens_no_stream() {
        local(async {
            let server = identity();
            let receiver = transport::fingerprint_of(&server.cert);
            let ep = Endpoint::server(open_server(&server), "127.0.0.1:0".parse().expect("addr"))
                .expect("server endpoint");
            let addr = ep.local_addr().expect("local addr");
            spawn_local(async move {
                while let Some(incoming) = ep.accept().await {
                    spawn_local(async move {
                        let _ = incoming.await;
                    });
                }
            });

            let client = identity();
            let store = || {
                crate::trust::TrustStore::new(&transport::fingerprint_of(&client.cert), 0)
                    .expect("our fingerprint")
            };
            // What the verifier saw during the handshake...
            let then: Trust = Arc::new(RwLock::new({
                let mut st = store();
                st.issue_confirmed(&receiver, "receiver", crate::trust::Caps::OUTBOUND)
                    .expect("issue");
                st
            }));
            // ...and what is true by the time the stream would open.
            let now: Trust = Arc::new(RwLock::new(store()));

            let ep = Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("endpoint");
            let cfg = client_config(&client, then, Arc::new(StdMutex::new(None)));
            let dialled = connect(ep, cfg, addr, None, now, 0).await;
            assert!(
                matches!(dialled, Err((_, LanMouseConnectionError::NotPermitted))),
                "a dial whose permission was withdrawn after the handshake was kept: {:?}",
                dialled.map(|(_, a)| a)
            );
        });
    }

    fn seen(pairs: &[(&str, &str)]) -> Vec<(SocketAddr, String)> {
        pairs
            .iter()
            .map(|(a, f)| (a.parse().expect("addr"), f.to_string()))
            .collect()
    }

    /// A hostname resolving to two addresses does NOT mean two addresses of one
    /// machine. An extra A record, an mDNS spoof, or a stale DHCP lease now held
    /// by someone else all produce exactly that shape.
    ///
    /// With one shared observed-slot the LAST verifier to run won, so an impostor
    /// that simply answers SLOWER than the real receiver decided which fingerprint
    /// the user was asked to trust — and the user, who just added this device and
    /// is expecting a prompt, approves it. Approving it authorizes the attacker in
    /// BOTH directions: outbound so every keystroke goes to them, and inbound so
    /// their input is injected here (#72).
    #[test]
    fn addresses_that_disagree_produce_no_prompt() {
        let d = decide_trust_prompt(&seen(&[
            ("10.0.0.5:4242", "aa:aa"),
            ("10.0.0.99:4242", "bb:bb"),
        ]));
        assert_eq!(
            d,
            TrustPrompt::Conflict,
            "two identities for one device must never be resolved by offering one of \
             them — the disagreement IS the finding, and a prompt naming neither \
             address cannot convey it"
        );
    }

    #[test]
    fn a_slower_impostor_does_not_win() {
        // Order here is arrival order. Last-write-wins would offer bb:bb.
        let d = decide_trust_prompt(&seen(&[
            ("10.0.0.5:4242", "aa:aa"),
            ("10.0.0.99:4242", "bb:bb"),
        ]));
        assert_ne!(
            d,
            TrustPrompt::Offer {
                addr: "10.0.0.99:4242".parse().expect("addr"),
                fp: "bb:bb".into()
            },
            "answering last must not decide who the user is asked to trust"
        );
    }

    #[test]
    fn agreeing_addresses_still_prompt() {
        // The ordinary case — one machine, several addresses — must keep working,
        // or this hardening has broken first-contact pairing instead.
        let d = decide_trust_prompt(&seen(&[
            ("10.0.0.5:4242", "aa:aa"),
            ("10.0.0.5:4243", "aa:aa"),
        ]));
        assert_eq!(
            d,
            TrustPrompt::Offer {
                addr: "10.0.0.5:4242".parse().expect("addr"),
                fp: "aa:aa".into()
            }
        );
    }

    #[test]
    fn a_single_address_still_prompts() {
        let d = decide_trust_prompt(&seen(&[("10.0.0.5:4242", "aa:aa")]));
        assert!(matches!(d, TrustPrompt::Offer { .. }));
    }

    #[test]
    fn nothing_answering_prompts_for_nothing() {
        assert_eq!(decide_trust_prompt(&[]), TrustPrompt::Nothing);
    }

    /// The mechanism behind the decision: within ONE dial, each address must
    /// record its own receiver's fingerprint. A shared slot leaves both holding
    /// whichever handshake finished last, which is what made the impostor's
    /// slowness decisive.
    #[test]
    fn each_address_in_one_dial_records_its_own_fingerprint() {
        transport::install_crypto_provider();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async {
            let client = identity();
            let empty: Trust = Arc::new(RwLock::new(
                crate::trust::TrustStore::new(&transport::fingerprint_of(&client.cert), 0)
                    .expect("our fingerprint"),
            ));

            let mut addrs = vec![];
            let mut fps = vec![];
            for _ in 0..2 {
                let server = identity();
                fps.push(transport::fingerprint_of(&server.cert));
                let ep =
                    Endpoint::server(open_server(&server), "127.0.0.1:0".parse().expect("addr"))
                        .expect("server endpoint");
                addrs.push(ep.local_addr().expect("local addr"));
                spawn_local(async move {
                    while let Some(incoming) = ep.accept().await {
                        spawn_local(async move {
                            let _ = incoming.await;
                        });
                    }
                });
            }

            let client_ep =
                Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("client endpoint");

            // built exactly as connect_client builds them
            let dials: Vec<Dial> = addrs
                .iter()
                .map(|&addr| {
                    let observed = Arc::new(StdMutex::new(None));
                    Dial {
                        addr,
                        cfg: client_config(&client, empty.clone(), observed.clone()),
                        observed,
                        proven: Arc::new(StdMutex::new(None)),
                    }
                })
                .collect();

            let _ = connect_any(&client_ep, &dials, None, &empty, 0).await;

            for (i, d) in dials.iter().enumerate() {
                assert_eq!(
                    d.observed.lock().expect("lock").clone().as_deref(),
                    Some(fps[i].as_str()),
                    "address {i} must record ITS OWN receiver — a shared slot would leave \
                     both holding whichever handshake finished last"
                );
            }
        });
    }

    /// A server presenting `presented`'s certificate and signing the
    /// handshake with `signer`'s key: `presented` itself when they are one,
    /// an impostor when not. Certificates are public; keys are not.
    fn server_signing_as(presented: &Identity, signer: &Identity) -> quinn::ServerConfig {
        #[derive(Debug)]
        struct Presents(Arc<rustls::sign::CertifiedKey>);
        impl rustls::server::ResolvesServerCert for Presents {
            fn resolve(
                &self,
                _: rustls::server::ClientHello<'_>,
            ) -> Option<Arc<rustls::sign::CertifiedKey>> {
                Some(self.0.clone())
            }
        }
        let key = rustls::crypto::aws_lc_rs::default_provider()
            .key_provider
            .load_private_key(signer.key.clone_key())
            .expect("a signing key");
        let certified = rustls::sign::CertifiedKey::new(vec![presented.cert.clone()], key);
        let mut crypto = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Presents(Arc::new(certified))));
        crypto.alpn_protocols = vec![transport::ALPN.to_vec()];
        quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(crypto).expect("quic server"),
        ))
    }

    // LEDGER R231-14 | class B | 1 return value: listed_machine_measured over the slots FpServerVerifier::measuring filled on real loopback handshakes
    /// A device pinned to no machine is pinned to a machine listed to pair
    /// again only once that machine proved its key at the device's address
    /// (#231). An impostor presenting the listed machine's certificate, and
    /// signing with a key of its own, is seen as that machine and measured
    /// as nothing.
    #[test]
    fn only_a_machine_that_signs_for_its_certificate_is_measured() {
        transport::install_crypto_provider();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        tokio::task::LocalSet::new().block_on(&rt, async {
            let (client, listed, impostor) = (identity(), identity(), identity());
            let listed_fp = transport::fingerprint_of(&listed.cert);
            let mut store =
                crate::trust::TrustStore::new(&transport::fingerprint_of(&client.cert), 0)
                    .expect("our fingerprint");
            store
                .list_to_pair_again(&listed_fp, "iridium", 0)
                .expect("listed");
            let trust: Trust = Arc::new(RwLock::new(store));
            let client_ep =
                Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("client endpoint");
            for (who, server, measured) in [
                (
                    "the listed machine",
                    server_signing_as(&listed, &listed),
                    true,
                ),
                (
                    "an impostor presenting its certificate",
                    server_signing_as(&listed, &impostor),
                    false,
                ),
            ] {
                let ep = Endpoint::server(server, "127.0.0.1:0".parse().expect("addr"))
                    .expect("server endpoint");
                let addr = ep.local_addr().expect("local addr");
                spawn_local(async move {
                    while let Some(incoming) = ep.accept().await {
                        spawn_local(async move {
                            let _ = incoming.await;
                        });
                    }
                });
                let (observed, proven) =
                    (Arc::new(StdMutex::new(None)), Arc::new(StdMutex::new(None)));
                let dial = Dial {
                    addr,
                    cfg: measuring_client_config(
                        &client,
                        trust.clone(),
                        observed.clone(),
                        proven.clone(),
                    ),
                    observed,
                    proven,
                };
                let dialled = connect_any(&client_ep, std::slice::from_ref(&dial), None, &trust, 0)
                    .await
                    .map(|_| ());
                let slot = |s: &Arc<StdMutex<Option<String>>>| -> Vec<(SocketAddr, String)> {
                    s.lock()
                        .expect("lock")
                        .clone()
                        .map(|fp| (addr, fp))
                        .into_iter()
                        .collect()
                };
                let (seen, proved) = (slot(&dial.observed), slot(&dial.proven));
                assert_eq!(
                    seen,
                    [(addr, listed_fp.clone())],
                    "precondition: {who} presented the listed machine's certificate"
                );
                assert!(
                    dialled.is_err(),
                    "{who}: a dial to a machine listed to pair again connected"
                );
                assert_eq!(
                    listed_machine_measured(&seen, &proved, &trust),
                    measured.then(|| (addr, listed_fp.clone())),
                    "{who}: a device pinned to no machine is pinned to a listed machine \
                     only when the answer at its address proved that machine's key (#231); \
                     proven: {proved:?}"
                );
            }
        });
    }

    // LEDGER T257-11 | class B | 1 return value: what_the_dial_read over the slots FpServerVerifier::measuring filled on real loopback handshakes
    /// A dial for a device pinned to no machine reads, for that machine's
    /// dial-in (#257), the machine that signed for its certificate at the
    /// device's address. Addresses that answered as different machines read
    /// as no one machine, which replaces an earlier read; an impostor
    /// presenting a machine's certificate reads as nothing, which leaves it.
    #[test]
    fn a_dial_reads_the_machine_that_signed_and_no_one_when_its_addresses_disagree() {
        transport::install_crypto_provider();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        tokio::task::LocalSet::new().block_on(&rt, async {
            let (client, desk, laptop, impostor) = (identity(), identity(), identity(), identity());
            let (desk_fp, laptop_fp) = (
                transport::fingerprint_of(&desk.cert),
                transport::fingerprint_of(&laptop.cert),
            );
            // Paired with neither: each dial is refused once the key is proven.
            let trust: Trust = Arc::new(RwLock::new(
                crate::trust::TrustStore::new(&transport::fingerprint_of(&client.cert), 0)
                    .expect("our fingerprint"),
            ));
            let client_ep =
                Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("client endpoint");
            let listening = |server: quinn::ServerConfig| {
                let ep = Endpoint::server(server, "127.0.0.1:0".parse().expect("addr"))
                    .expect("server endpoint");
                let addr = ep.local_addr().expect("local addr");
                spawn_local(async move {
                    while let Some(incoming) = ep.accept().await {
                        spawn_local(async move {
                            let _ = incoming.await;
                        });
                    }
                });
                addr
            };
            let read = |addrs: Vec<SocketAddr>| {
                let dials: Vec<Dial> = addrs
                    .into_iter()
                    .map(|addr| {
                        let (observed, proven) =
                            (Arc::new(StdMutex::new(None)), Arc::new(StdMutex::new(None)));
                        Dial {
                            addr,
                            cfg: measuring_client_config(
                                &client,
                                trust.clone(),
                                observed.clone(),
                                proven.clone(),
                            ),
                            observed,
                            proven,
                        }
                    })
                    .collect();
                let (client_ep, trust) = (client_ep.clone(), trust.clone());
                async move {
                    let dialled = connect_any(&client_ep, &dials, None, &trust, 0).await;
                    assert!(
                        dialled.is_err(),
                        "precondition: a dial to a stranger connected"
                    );
                    let slot = |d: &Dial, proven: bool| {
                        let s = if proven { &d.proven } else { &d.observed };
                        s.lock().expect("lock").clone().map(|fp| (d.addr, fp))
                    };
                    let seen: Vec<_> = dials.iter().filter_map(|d| slot(d, false)).collect();
                    let proven: Vec<_> = dials.iter().filter_map(|d| slot(d, true)).collect();
                    what_the_dial_read(&seen, &proven, |_| true)
                }
            };
            let at_desk = listening(open_server(&desk));
            let at_laptop = listening(open_server(&laptop));
            let copied = listening(server_signing_as(&desk, &impostor));

            assert_eq!(
                read(vec![at_desk]).await,
                Some(Some((at_desk, desk_fp.clone()))),
                "the machine that signed at the device's address"
            );
            assert_eq!(
                read(vec![at_desk, at_laptop]).await,
                Some(None),
                "addresses that answered as {desk_fp} and {laptop_fp} were read as one \
                 machine, or left an earlier read standing"
            );
            assert_eq!(
                read(vec![copied]).await,
                None,
                "a copied certificate signed with another key was read as its machine"
            );
        });
    }

    /// A server for `me` that asks every dialler for its certificate,
    /// accepts any, and counts the ones presented.
    fn counting_client_certs(
        me: &Identity,
    ) -> (quinn::ServerConfig, Arc<std::sync::atomic::AtomicU32>) {
        use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
        #[derive(Debug)]
        struct Counts(
            Arc<std::sync::atomic::AtomicU32>,
            Arc<rustls::crypto::CryptoProvider>,
        );
        impl ClientCertVerifier for Counts {
            fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
                &[]
            }
            fn verify_client_cert(
                &self,
                _: &CertificateDer<'_>,
                _: &[CertificateDer<'_>],
                _: rustls::pki_types::UnixTime,
            ) -> Result<ClientCertVerified, rustls::Error> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(ClientCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                rustls::crypto::verify_tls12_signature(
                    message,
                    cert,
                    dss,
                    &self.1.signature_verification_algorithms,
                )
            }
            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                rustls::crypto::verify_tls13_signature(
                    message,
                    cert,
                    dss,
                    &self.1.signature_verification_algorithms,
                )
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                self.1.signature_verification_algorithms.supported_schemes()
            }
        }
        let presented = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut crypto = rustls::ServerConfig::builder()
            .with_client_cert_verifier(Arc::new(Counts(presented.clone(), provider)))
            .with_single_cert(vec![me.cert.clone()], me.key.clone_key())
            .expect("server cert");
        crypto.alpn_protocols = vec![transport::ALPN.to_vec()];
        let config = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(crypto).expect("quic server"),
        ));
        (config, presented)
    }

    // LEDGER T257-9 | class B | 1 return value: a real loopback handshake under FpServerVerifier::measuring and client_config; 6 struct state: the proven slot, and the receiver's count of certificates presented to it
    /// A dial for a device pinned to no machine lets the receiver prove its
    /// key before refusing it (#257). Nothing refused before is let in: a
    /// receiver this machine may not drive is refused though it signed, and
    /// this machine's certificate is never presented to it, by that dial or
    /// by a pinned device's.
    #[test]
    fn a_receiver_that_signs_and_may_not_be_driven_is_refused_without_our_certificate() {
        transport::install_crypto_provider();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        tokio::task::LocalSet::new().block_on(&rt, async {
            let (client, stranger, receiver) = (identity(), identity(), identity());
            let mut store =
                crate::trust::TrustStore::new(&transport::fingerprint_of(&client.cert), 0)
                    .expect("our fingerprint");
            store
                .issue_confirmed(
                    &transport::fingerprint_of(&receiver.cert),
                    "receiver",
                    crate::trust::Caps::OUTBOUND,
                )
                .expect("issue");
            let trust: Trust = Arc::new(RwLock::new(store));
            for measuring in [true, false] {
                for (who, answering, may_drive) in [
                    ("a stranger", &stranger, false),
                    ("a receiver this machine may drive", &receiver, true),
                ] {
                    let (server, presented) = counting_client_certs(answering);
                    let ep = Endpoint::server(server, "127.0.0.1:0".parse().expect("addr"))
                        .expect("server endpoint");
                    let addr = ep.local_addr().expect("local addr");
                    spawn_local(async move {
                        while let Some(incoming) = ep.accept().await {
                            spawn_local(async move {
                                if let Ok(conn) = incoming.await {
                                    tokio::time::sleep(Duration::from_secs(4)).await;
                                    drop(conn);
                                }
                            });
                        }
                    });
                    let (observed, proven) =
                        (Arc::new(StdMutex::new(None)), Arc::new(StdMutex::new(None)));
                    let cfg = if measuring {
                        measuring_client_config(&client, trust.clone(), observed, proven.clone())
                    } else {
                        client_config(&client, trust.clone(), observed)
                    };
                    let mut client_ep = Endpoint::client("127.0.0.1:0".parse().expect("addr"))
                        .expect("client endpoint");
                    client_ep.set_default_client_config(cfg);
                    let connected = dials_ok(&client_ep, addr).await;
                    let proved = proven.lock().expect("lock").clone();
                    assert_eq!(
                        (
                            connected,
                            presented.load(std::sync::atomic::Ordering::SeqCst) > 0,
                            proved,
                        ),
                        (
                            may_drive,
                            may_drive,
                            measuring.then(|| transport::fingerprint_of(&answering.cert)),
                        ),
                        "{who}, measuring: {measuring}: (connected, our certificate \
                         presented to it, key proven)"
                    );
                }
            }
        });
    }

    /// The outbound mirror of `listen::tests::revoked_peer_cannot_resume_its_way_back_in`.
    /// A resumed CLIENT handshake skips SERVER-certificate verification, so without
    /// `Resumption::disabled()` we would keep driving a receiver we had just revoked
    /// -- `FpServerVerifier` and the fail-closed pin both silently bypassed.
    #[test]
    fn revoked_receiver_cannot_be_redialed_by_resuming() {
        transport::install_crypto_provider();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async {
            let server = identity();
            let client = identity();
            let server_fp = transport::fingerprint_of(&server.cert);

            let server_ep =
                Endpoint::server(open_server(&server), "127.0.0.1:0".parse().expect("addr"))
                    .expect("server endpoint");
            let addr = server_ep.local_addr().expect("local addr");
            spawn_local(async move {
                while let Some(incoming) = server_ep.accept().await {
                    spawn_local(async move {
                        if let Ok(conn) = incoming.await {
                            // outlive the client's survival probe
                            tokio::time::sleep(Duration::from_secs(4)).await;
                            drop(conn);
                        }
                    });
                }
            });

            // we trust this receiver (as if just approved)
            // We may drive this receiver, as if just approved. Outbound only.
            let trusted: Trust = Arc::new(RwLock::new({
                let mut st =
                    crate::trust::TrustStore::new(&transport::fingerprint_of(&client.cert), 0)
                        .expect("our fingerprint");
                st.issue_confirmed(&server_fp, "receiver", crate::trust::Caps::OUTBOUND)
                    .expect("issue");
                st
            }));
            let observed = Arc::new(StdMutex::new(None));

            // ONE endpoint + config across both dials, so a ticket can be cached
            let mut client_ep =
                Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("client endpoint");
            client_ep.set_default_client_config(client_config(&client, trusted.clone(), observed));

            assert!(
                dials_ok(&client_ep, addr).await,
                "a trusted receiver must be dialable"
            );

            // revoke the receiver — what remove_authorized_key does to the shared map
            trusted.write().expect("lock").forget(&server_fp);

            assert!(
                !dials_ok(&client_ep, addr).await,
                "REGRESSION: kept driving a REVOKED receiver — the outbound handshake \
                 resumed and skipped FpServerVerifier"
            );
        });
    }
}

#[cfg(test)]
mod a_device_edit_touches_only_that_device {
    //! A dial, a teardown and a revocation each belong to one device, and must
    //! not land on another or outlive the one they belong to (#97, #94).
    //!
    //! A dial reads the device's address, waits for the handshake, then writes
    //! the identity it learned and the link it opened back onto the device.
    //! Anything can happen to the device during that wait: it can be deleted,
    //! re-addressed, or replaced by a reload.

    use std::{
        net::{IpAddr, Ipv4Addr},
        time::Duration,
    };

    use hops_ipc::Position;
    use hops_proto::ProtoEvent;

    use crate::test_harness::{Dialer, Door, dialer, door, machine, run_local, trust, wait_until};
    use crate::trust::Caps;

    const PATIENCE: Duration = Duration::from_secs(10);

    /// A device whose dial has reached the receiver and is held there.
    async fn a_dial_held_at_the_door() -> (Door, Dialer, String) {
        let receiver = machine();
        let sender = machine();
        let door = door(&receiver);
        let d = dialer(
            &sender,
            trust(&sender, &[&receiver], Caps::OUTBOUND),
            door.port,
            Position::Left,
        );
        let _ = d.conn.send(ProtoEvent::Ping, d.handle).await;
        wait_until("the dial to reach the receiver", PATIENCE, || {
            door.knocks() > 0
        })
        .await;
        (door, d, receiver.fingerprint)
    }

    #[derive(Debug, PartialEq)]
    enum Landed {
        /// The dial wrote its identity or address onto a device.
        Written,
        /// The dial's connection was closed.
        Closed,
        /// Neither, within the patience.
        LeftOpen,
    }

    async fn once_let_in(door: &Door, written: impl Fn() -> bool) -> Landed {
        door.open();
        let started = tokio::time::Instant::now();
        while started.elapsed() < PATIENCE {
            if written() {
                return Landed::Written;
            }
            if door.closed() > 0 {
                return Landed::Closed;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Landed::LeftOpen
    }

    // LEDGER T5 | class B | 6 struct state: ClientManager after LanMouseConnection::send's dial, 2 connection closed at the receiver
    #[test]
    fn a_dial_that_lands_after_its_device_was_removed_writes_nothing() {
        run_local(async {
            let (door, d, _) = a_dial_held_at_the_door().await;

            // The user deletes the device while its dial is out, then adds
            // another, which points nowhere yet.
            assert!(d.clients.remove_client(d.handle).is_some(), "precondition");
            let other = d.clients.add_client();

            let landed = once_let_in(&door, || {
                let (_, s) = d.clients.get_state(other).expect("the new device");
                s.peer_fingerprint.is_some() || s.active_addr.is_some()
            })
            .await;
            assert_eq!(
                landed,
                Landed::Closed,
                "a dial for a deleted device finished after another device was \
                 added. It must write nothing and close its connection; Written \
                 means the deleted machine's identity and link landed on the new \
                 device, LeftOpen means an open link nothing can address, which \
                 still receives clipboard text (#97)."
            );
        });
    }

    // LEDGER T6 | class B | 6 struct state: ClientManager after LanMouseConnection::send's dial, 2 connection closed at the receiver
    #[test]
    fn a_dial_that_lands_after_its_device_was_readdressed_writes_nothing() {
        run_local(async {
            let (door, d, _) = a_dial_held_at_the_door().await;

            // The user points the device at another machine while its dial to
            // the old address is out.
            d.clients
                .set_fix_ips(d.handle, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]);

            let landed = once_let_in(&door, || {
                let (_, s) = d.clients.get_state(d.handle).expect("the device");
                s.peer_fingerprint.is_some() || s.active_addr.is_some()
            })
            .await;
            assert_eq!(
                landed,
                Landed::Closed,
                "a dial to the device's OLD address finished after it was pointed \
                 elsewhere. Written means the old machine's identity became the \
                 device's pin and its link the device's connection, so input \
                 meant for the new address goes to the old machine (#97)."
            );
        });
    }

    // LEDGER T2183 | class B | 6 struct state: ClientManager after LanMouseConnection::send's dial, 2 connections knocked and closed at the receiver
    #[test]
    fn a_dial_that_lands_after_its_device_was_switched_off_keeps_no_link() {
        run_local(async {
            let (door, d, _) = a_dial_held_at_the_door().await;

            // The user switches the device off while its dial is out.
            assert!(d.clients.deactivate_client(d.handle), "precondition");

            let landed = once_let_in(&door, || d.clients.active_addr(d.handle).is_some()).await;
            assert_eq!(
                landed,
                Landed::Closed,
                "a dial finished after its device was switched off. Written means \
                 the device holds a link while it shows as off, LeftOpen that the \
                 link was kept anyway; switching a device off closes its link (#218)."
            );

            // Switched back on, it is dialled again.
            assert!(d.clients.activate_client(d.handle), "precondition");
            let started = tokio::time::Instant::now();
            while door.knocks() < 2 {
                assert!(
                    started.elapsed() < PATIENCE,
                    "a device whose late dial was closed was never dialled again \
                     after it was switched back on"
                );
                let _ = d.conn.send(ProtoEvent::Ping, d.handle).await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            wait_until("the new dial to hold the link", PATIENCE, || {
                d.clients.active_addr(d.handle).is_some()
            })
            .await;
        });
    }

    // LEDGER T2186 | class B | 6 struct state: ClientManager::active_addr after LanMouseConnection::send's second dial; 2 connections closed at the receiver
    #[test]
    fn a_link_dialled_again_to_the_same_address_outlives_the_old_links_tasks() {
        run_local(async {
            let (receiver, sender) = (machine(), machine());
            let door = door(&receiver);
            door.open();
            let d = dialer(
                &sender,
                trust(&sender, &[&receiver], Caps::OUTBOUND),
                door.port,
                Position::Left,
            );
            let _ = d.conn.send(ProtoEvent::Ping, d.handle).await;
            wait_until("the first dial to hold the link", PATIENCE, || {
                d.clients.active_addr(d.handle).is_some()
            })
            .await;

            // Switched off and straight back on: the link closes, and the
            // next crossing dials the same address again.
            let pin = d.clients.peer_fingerprint(d.handle);
            assert_eq!(
                d.conn
                    .revoker()
                    .close_device(d.handle, pin.as_deref())
                    .await,
                1,
                "precondition: the link was up"
            );
            let _ = d.conn.send(ProtoEvent::Ping, d.handle).await;
            wait_until("the second dial to hold the link", PATIENCE, || {
                door.knocks() == 2 && d.clients.active_addr(d.handle).is_some()
            })
            .await;

            // The old link's ping task finds it ended within one ping
            // interval, 500 ms. Three of them later, the new link is up.
            tokio::time::sleep(Duration::from_millis(1500)).await;
            assert_eq!(
                (door.closed(), d.clients.active_addr(d.handle).is_some()),
                (1, true),
                "(links closed at the receiver, device shown connected): the old \
                 link's tasks ended the new link to the same address"
            );
        });
    }

    // LEDGER T7 | class B | 2 streams and close seen at the receiver: OutboundRevoker, ClipboardSender::broadcast
    #[test]
    fn deleting_a_connected_device_closes_its_link_and_sends_it_no_clipboard() {
        run_local(async {
            let (door, d, receiver) = a_dial_held_at_the_door().await;
            door.open();
            wait_until("the link to come up", PATIENCE, || door.streams() > 0).await;

            // What deleting the device does: the device is removed, and the
            // revocation that goes with it closes the link after that.
            assert!(d.clients.remove_client(d.handle).is_some(), "precondition");
            d.conn.revoker().close_fingerprint(&receiver).await;

            let streams = door.streams();
            d.conn
                .clipboard_sender()
                .broadcast("copied after the delete".to_string())
                .await;
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(
                (door.closed(), door.streams() - streams),
                (1, 0),
                "(links closed, clipboard transfers sent) after deleting a \
                 connected device. The link has to close whether or not a \
                 device still points at it, or clipboard keeps flowing to a \
                 machine the user removed."
            );
        });
    }
}

#[cfg(test)]
mod a_closed_link_is_shown_down {
    //! When a link to a receiver closes, the app is told at once, so the
    //! device stops showing as up (#156, #34).
    //!
    //! These dial a real listener, whose emulation injects into a recording,
    //! with the production dialler, and watch the notices the service turns
    //! into what the frontend is sent.

    use super::*;
    use crate::emulation::Emulation;
    use crate::listen::{ConnRevoker, LanMouseListener};
    use crate::test_harness::{Dialer, Machine, dialer, machine, run_local, trust, wait_until};
    use crate::trust::Caps;
    use futures::FutureExt;
    use input_emulation::recording::Recording;
    use input_event::{Event, PointerEvent};

    /// Loopback delivers a close in about a millisecond.
    const AT_ONCE: Duration = Duration::from_secs(1);

    struct Link {
        sender: Machine,
        dialer: Dialer,
        /// Closes the receiver's side of the link.
        revoker: ConnRevoker,
        recording: Recording,
        _emulation: Emulation,
    }

    /// A dialler with a live link to a receiver that injects into a
    /// recording, once the receiver has answered everything it answers when
    /// a link comes up.
    async fn link() -> Link {
        let receiver = machine();
        let sender = machine();
        let receiver_trust = trust(&receiver, &[&sender], Caps::INBOUND);
        let (clipboard_tx, _) = channel();
        let (listener, port) = LanMouseListener::bind_loopback(
            receiver.identity.clone(),
            receiver_trust.clone(),
            clipboard_tx,
        )
        .await
        .expect("listener");
        let revoker = listener.revoker();
        let recording = Recording::new();
        let emulation = Emulation::new(Some(recording.backend()), listener, receiver_trust);
        let dialer = dialer(
            &sender,
            trust(&sender, &[&receiver], Caps::OUTBOUND),
            port,
            hops_ipc::Position::Left,
        );
        dialer.until_alive().await;
        // The receiver's Hello and Capability each raise a notice of their
        // own. Once both are in, nothing more is due while the link is up.
        wait_until(
            "the receiver's Hello and Capability",
            Duration::from_secs(10),
            || {
                dialer
                    .clients
                    .get_state(dialer.handle)
                    .is_some_and(|(_, s)| s.peer_commit.is_some() && s.peer_caps.is_some())
            },
        )
        .await;
        Link {
            sender,
            dialer,
            revoker,
            recording,
            _emulation: emulation,
        }
    }

    impl Link {
        /// Forget every notice so far.
        fn drain(&mut self) {
            while let Some(Some(_)) = self.dialer.notices.state.recv().now_or_never() {}
        }

        /// Close the link from the receiver's end, and wait at most
        /// [`AT_ONCE`] for the dialler to say its state changed.
        async fn close_and_hear(&mut self) -> Option<ClientHandle> {
            self.revoker
                .close_fingerprint(&self.sender.fingerprint)
                .await;
            tokio::time::timeout(AT_ONCE, self.dialer.notices.state.recv())
                .await
                .ok()
                .flatten()
        }

        fn state(&self) -> hops_ipc::ClientState {
            self.dialer
                .clients
                .get_state(self.dialer.handle)
                .expect("the client")
                .1
        }
    }

    // LEDGER T64 | class B | 6 struct state: LanMouseConnection state notice + ClientManager after the receiver closes the link
    /// The case in #34: the other end closes, and the device must stop
    /// showing as up. `disconnect` cleared the state but told nobody, so the
    /// frontend kept a green dot for a peer that was gone.
    #[test]
    fn a_link_the_receiver_closes_is_shown_down_within_a_second() {
        run_local(async {
            let mut l = link().await;
            l.drain();

            let heard = l.close_and_hear().await;

            assert_eq!(
                heard,
                Some(l.dialer.handle),
                "the receiver closed the link and the app was not told within {AT_ONCE:?}"
            );
            let state = l.state();
            assert!(
                !state.alive && state.active_addr.is_none(),
                "told, but the state it would show is still up: {state:?}"
            );
        });
    }

    // LEDGER T65 | class B | 6 struct state: LanMouseConnection state notice + ClientManager after a refusing receiver closes the link
    /// A receiver that said it takes no input shows as up and refusing. When
    /// its link closes that is no longer true either, although `alive` was
    /// already false and does not change.
    #[test]
    fn a_link_that_was_refusing_input_is_shown_down_when_it_closes() {
        run_local(async {
            let mut l = link().await;
            // The receiver's input emulation fails, so from its next Pong it
            // answers that it takes no input.
            l.dialer
                .send(ProtoEvent::Enter(hops_proto::Position::Right))
                .await;
            let motion = Event::Pointer(PointerEvent::Motion {
                time: 0,
                dx: 1.0,
                dy: 0.0,
            });
            l.recording.fail_when(move |e| *e == motion);
            l.dialer.send(ProtoEvent::Input(motion)).await;
            wait_until(
                "the receiver to say it takes no input",
                Duration::from_secs(10),
                || !l.dialer.clients.alive(l.dialer.handle),
            )
            .await;
            assert!(
                l.state().active_addr.is_some(),
                "precondition: the link is still up and refusing: {:?}",
                l.state()
            );
            l.drain();

            let heard = l.close_and_hear().await;

            assert_eq!(
                heard,
                Some(l.dialer.handle),
                "a refusing receiver closed the link and the app was not told \
                 within {AT_ONCE:?}, so it keeps showing the device as up"
            );
            assert!(
                l.state().active_addr.is_none(),
                "told, but the state it would show still has the link: {:?}",
                l.state()
            );
        });
    }
}

#[cfg(test)]
mod a_refusing_receiver_is_reported {
    //! A receiver checks this machine's certificate after this machine's half
    //! of the handshake, so its refusal ends a link that looked open, and the
    //! dial reported nothing: the device showed no change and only the log
    //! said why (#171).
    use super::*;
    use crate::listen::LanMouseListener;
    use crate::test_harness::{dialer, machine, next_within, run_local, trust};
    use crate::trust::Caps;

    // LEDGER T2380 | class B | 3 message on the dialler's refusal channel, real listener over loopback
    #[test]
    fn a_receiver_that_refuses_this_machine_is_reported_by_name() {
        run_local(async {
            let sender = machine();
            let receiver = machine();
            let (clip_tx, _clip_rx) = channel();
            // It holds no pairing with the sender, as after it removed it.
            let (_listener, port) = LanMouseListener::bind_loopback(
                receiver.identity.clone(),
                trust(&receiver, &[], Caps::INBOUND),
                clip_tx,
            )
            .await
            .expect("listener");
            let mut d = dialer(
                &sender,
                trust(&sender, &[&receiver], Caps::OUTBOUND),
                port,
                hops_ipc::Position::Left,
            );
            let _ = d.conn.send(ProtoEvent::Ping, d.handle).await;
            let reported = next_within(&mut d.notices.refusals, Duration::from_secs(10)).await;
            assert_eq!(
                reported,
                Some(DialRefusal::Forgotten {
                    handle: d.handle,
                    fingerprint: receiver.fingerprint.clone(),
                    addr: SocketAddr::new("127.0.0.1".parse().expect("ip"), port),
                }),
                "a receiver that refused this machine as one it holds no pairing \
                 with was not reported as such (#184)"
            );
        });
    }
}
