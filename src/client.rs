use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashSet},
    net::{IpAddr, SocketAddr},
    rc::Rc,
};

use hops_ipc::{ClientConfig, ClientHandle, ClientState, Geometry, Position};

use crate::config::ConfigClient;

#[derive(Clone, Default)]
pub struct ClientManager {
    clients: Rc<RefCell<Clients>>,
}

/// Every device, under a handle that is never handed out twice.
///
/// Work that outlives a request holds a handle across an await: a dial reads
/// the device's address, waits for the handshake, then writes the identity and
/// link it got back through the handle. The handles used to be slab indexes, so
/// a freed one went straight to the next device, and a late write landed on
/// whichever machine held the index by then (#97). A handle that is never
/// reused makes every such write to a removed device a no-op.
#[derive(Default)]
struct Clients {
    next: ClientHandle,
    entries: BTreeMap<ClientHandle, (ClientConfig, ClientState)>,
    /// Devices whose peer has answered a ping on the link it has now. Until
    /// it has, `alive` false says only that it has not answered yet, not
    /// that it refuses input.
    answered: BTreeSet<ClientHandle>,
    /// The machine a device's dial reached when another device already
    /// dialled it, so the service can say which (#12). Dropped when the
    /// device is pinned, pointed elsewhere or removed.
    refused_as: BTreeMap<ClientHandle, String>,
    /// The machine whose key signed the handshake at an address a device's
    /// own dial reached, whether or not the dial then went through, and
    /// that address: the device the person added for that machine, before
    /// it is pinned to it. A machine that pairs on its own dial and then
    /// dials this one to be driven goes to this device rather than to a
    /// second one (#257). Never saved, and not a pin: it grants nothing and
    /// carries nothing. Dropped when the device is pinned or removed, and
    /// worth nothing once the device no longer dials that address.
    answered_as: BTreeMap<ClientHandle, (SocketAddr, String)>,
}

impl Clients {
    fn get(&self, handle: ClientHandle) -> Option<&(ClientConfig, ClientState)> {
        self.entries.get(&handle)
    }

    fn get_mut(&mut self, handle: ClientHandle) -> Option<&mut (ClientConfig, ClientState)> {
        self.entries.get_mut(&handle)
    }

    fn iter(&self) -> impl Iterator<Item = (ClientHandle, &(ClientConfig, ClientState))> {
        self.entries.iter().map(|(h, c)| (*h, c))
    }

    fn iter_mut(
        &mut self,
    ) -> impl Iterator<Item = (ClientHandle, &mut (ClientConfig, ClientState))> {
        self.entries.iter_mut().map(|(h, c)| (*h, c))
    }

    /// The device that dials the machine `fingerprint`: of the devices
    /// pinned to it, the one added first.
    fn dialler_of(&self, fingerprint: &str) -> Option<ClientHandle> {
        self.iter()
            .find(|(_, (_, s))| {
                s.peer_fingerprint
                    .as_deref()
                    .is_some_and(|pin| pin.eq_ignore_ascii_case(fingerprint))
            })
            .map(|(h, _)| h)
    }
}

/// Why [`ClientManager::pin`] pinned nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PinRefused {
    /// Another device already dials that machine (#12).
    Dialled(ClientHandle),
    /// The device is pinned to another machine already (#257).
    PinnedElsewhere(String),
}

impl std::fmt::Display for PinRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Dialled(other) => write!(f, "client {other} already dials that machine"),
            Self::PinnedElsewhere(pin) => write!(f, "it is pinned to {pin}"),
        }
    }
}

/// What a config reload changes: the devices whose entry is gone or edited,
/// and the entries to add for them. An entry the file still holds unchanged
/// keeps its device, handle and connection.
pub(crate) struct Reload {
    pub(crate) stale: Vec<ClientHandle>,
    pub(crate) fresh: Vec<ConfigClient>,
}

impl ClientManager {
    /// get all clients
    pub fn clients(&self) -> Vec<(ClientConfig, ClientState)> {
        self.clients
            .borrow()
            .iter()
            .map(|(_, c)| c.clone())
            .collect::<Vec<_>>()
    }

    pub fn add_with_config(&self, config_client: ConfigClient) -> ClientHandle {
        let config = ClientConfig {
            label: config_client.label,
            hostname: config_client.hostname,
            fix_ips: config_client.ips.into_iter().collect(),
            port: config_client.port,
            pos: config_client.pos,
            cmd: config_client.enter_hook,
            geometry: config_client.geometry,
        };
        let state = ClientState {
            active: config_client.active,
            ips: HashSet::from_iter(config.fix_ips.iter().cloned()),
            // seed the pin from config so the device view can join this client to
            // its authorized_fingerprints entry from a COLD START, and so the
            // fail-closed dial pin survives a restart
            // A device with no address, pinned to its machine, is one that
            // dials this machine to be driven (#15): nothing else reaches it.
            dials_us: config.hostname.is_none()
                && config.fix_ips.is_empty()
                && config_client.fingerprint.is_some(),
            peer_fingerprint: config_client.fingerprint,
            ..Default::default()
        };
        let handle = self.add_client();
        self.set_config(handle, config);
        self.set_state(handle, state);
        handle
    }

    /// add a new client to this manager
    pub fn add_client(&self) -> ClientHandle {
        let mut clients = self.clients.borrow_mut();
        let handle = clients.next;
        clients.next += 1;
        clients.entries.insert(handle, Default::default());
        handle
    }

    /// set the config of the given client
    pub fn set_config(&self, handle: ClientHandle, config: ClientConfig) {
        if let Some((c, _)) = self.clients.borrow_mut().get_mut(handle) {
            *c = config;
        }
    }

    /// set the state of the given client
    pub fn set_state(&self, handle: ClientHandle, state: ClientState) {
        if let Some((_, s)) = self.clients.borrow_mut().get_mut(handle) {
            *s = state;
        }
    }

    /// activate the given client
    /// returns, whether the client was activated
    pub fn activate_client(&self, handle: ClientHandle) -> bool {
        let mut clients = self.clients.borrow_mut();
        match clients.get_mut(handle) {
            Some((_, s)) if !s.active => {
                s.active = true;
                true
            }
            _ => false,
        }
    }

    /// deactivate the given client
    /// returns, whether the client was deactivated
    pub fn deactivate_client(&self, handle: ClientHandle) -> bool {
        let mut clients = self.clients.borrow_mut();
        match clients.get_mut(handle) {
            Some((_, s)) if s.active => {
                s.active = false;
                true
            }
            _ => false,
        }
    }

    /// The devices switched on and pinned to `fingerprint`: the ones a
    /// connection that proved it speaks for.
    ///
    /// Not found by address. Two machines can dial from one address, two
    /// virtual machines behind one host's NAT for instance, and one machine
    /// from several, so the address a connection came from names no device.
    pub(crate) fn pinned_to(&self, fingerprint: &str) -> Vec<ClientHandle> {
        self.clients
            .borrow()
            .iter()
            .filter(|(_, (_, s))| s.active && s.peer_fingerprint.as_deref() == Some(fingerprint))
            .map(|(h, _)| h)
            .collect()
    }

    /// get the client at the given position
    pub fn client_at(&self, pos: Position) -> Option<ClientHandle> {
        self.clients
            .borrow()
            .iter()
            .find_map(|(k, (c, s))| (s.active && c.pos == pos).then_some(k))
    }

    pub(crate) fn get_hostname(&self, handle: ClientHandle) -> Option<String> {
        self.clients
            .borrow_mut()
            .get_mut(handle)
            .and_then(|(c, _)| c.hostname.clone())
    }

    /// get the position of the corresponding client
    pub(crate) fn get_pos(&self, handle: ClientHandle) -> Option<Position> {
        self.clients.borrow().get(handle).map(|(c, _)| c.pos)
    }

    /// remove a client from the list
    pub fn remove_client(&self, client: ClientHandle) -> Option<(ClientConfig, ClientState)> {
        let mut clients = self.clients.borrow_mut();
        clients.answered.remove(&client);
        clients.refused_as.remove(&client);
        clients.answered_as.remove(&client);
        clients.entries.remove(&client)
    }

    /// get the config & state of the given client
    pub fn get_state(&self, handle: ClientHandle) -> Option<(ClientConfig, ClientState)> {
        self.clients.borrow().get(handle).cloned()
    }

    /// get the current config & state of all clients
    pub fn get_client_states(&self) -> Vec<(ClientHandle, ClientConfig, ClientState)> {
        self.clients
            .borrow()
            .iter()
            .map(|(k, v)| (k, v.0.clone(), v.1.clone()))
            .collect()
    }

    /// Set the addresses the device is dialled at.
    ///
    /// The pin stays (#99): an address says where to dial, not which machine
    /// is trusted there. The machine answering at the new address has to
    /// present the pinned fingerprint, and any other is refused at the dial.
    pub fn set_fix_ips(&self, handle: ClientHandle, fix_ips: Vec<IpAddr>) {
        let mut clients = self.clients.borrow_mut();
        if let Some((c, _)) = clients.get_mut(handle) {
            if c.fix_ips != fix_ips {
                c.fix_ips = fix_ips;
                clients.refused_as.remove(&handle);
            }
        }
        drop(clients);
        self.update_ips(handle);
    }

    /// update the dns-ips of the client
    pub fn set_dns_ips(&self, handle: ClientHandle, dns_ips: Vec<IpAddr>) {
        if let Some((_, s)) = self.clients.borrow_mut().get_mut(handle) {
            s.dns_ips = dns_ips
        }
        self.update_ips(handle);
    }

    fn update_ips(&self, handle: ClientHandle) {
        if let Some((c, s)) = self.clients.borrow_mut().get_mut(handle) {
            s.ips = c
                .fix_ips
                .iter()
                .cloned()
                .chain(s.dns_ips.iter().cloned())
                .collect::<HashSet<_>>();
        }
    }

    /// Set the hostname the device is dialled at, which clears the active
    /// address and the addresses resolved for the old name.
    ///
    /// The pin stays (#99), as for [`Self::set_fix_ips`]: a new name that
    /// resolves to another machine reaches nothing.
    pub fn set_hostname(&self, handle: ClientHandle, hostname: Option<String>) -> bool {
        let mut clients = self.clients.borrow_mut();
        let Some((c, s)) = clients.get_mut(handle) else {
            return false;
        };

        // hostname changed
        if c.hostname != hostname {
            c.hostname = hostname;
            s.active_addr = None;
            s.dns_ips.clear();
            clients.refused_as.remove(&handle);
            drop(clients);
            self.update_ips(handle);
            true
        } else {
            false
        }
    }

    /// Name the device, or clear its name with `None` or a blank one. Only
    /// the name: where it is dialled and which machine it is pinned to stay
    /// as they are (#13). Returns whether the name changed.
    pub(crate) fn set_label(&self, handle: ClientHandle, label: Option<String>) -> bool {
        let label = label
            .map(|l| hops_ipc::identity::sanitize_label(l.trim()))
            .filter(|l| !l.trim().is_empty());
        match self.clients.borrow_mut().get_mut(handle) {
            Some((c, _)) if c.label != label => {
                c.label = label;
                true
            }
            _ => false,
        }
    }

    /// The device's name, if it was given one.
    pub(crate) fn get_label(&self, handle: ClientHandle) -> Option<String> {
        self.clients
            .borrow()
            .get(handle)
            .and_then(|(c, _)| c.label.clone())
    }

    /// update the port of the client
    pub(crate) fn set_port(&self, handle: ClientHandle, port: u16) {
        match self.clients.borrow_mut().get_mut(handle) {
            Some((c, s)) if c.port != port => {
                c.port = port;
                s.active_addr = s.active_addr.map(|a| SocketAddr::new(a.ip(), port));
            }
            _ => {}
        };
    }

    /// update the position of the client
    /// returns true, if a change in capture position is required (pos changed & client is active)
    pub(crate) fn set_pos(&self, handle: ClientHandle, pos: Position) -> bool {
        match self.clients.borrow_mut().get_mut(handle) {
            Some((c, s)) if c.pos != pos => {
                log::info!("update pos {handle} {} -> {}", c.pos, pos);
                c.pos = pos;
                s.active
            }
            _ => false,
        }
    }

    /// Where the device is drawn on the arrange canvas, saved with the rest
    /// of its entry (#174). Unlike `set_pos` it does not touch capture: the
    /// edge the pointer crosses at is still `pos`.
    pub(crate) fn set_geometry(&self, handle: ClientHandle, geometry: Option<Geometry>) {
        if let Some((c, _s)) = self.clients.borrow_mut().get_mut(handle) {
            c.geometry = geometry;
        }
    }

    /// set resolving status of the client
    pub(crate) fn set_resolving(&self, handle: ClientHandle, status: bool) {
        if let Some((_, s)) = self.clients.borrow_mut().get_mut(handle) {
            s.resolving = status;
        }
    }

    /// get the enter hook command
    pub(crate) fn get_enter_cmd(&self, handle: ClientHandle) -> Option<String> {
        self.clients
            .borrow()
            .get(handle)
            .and_then(|(c, _)| c.cmd.clone())
    }

    /// Match a reloaded config against the devices already here.
    ///
    /// Each entry in the file claims a device whose own entry reads exactly
    /// the same, so a reload that changed nothing about a device leaves it
    /// alone: same handle, same connection, same capture. Anything else is
    /// replaced, and the replacement gets a handle never used before, so
    /// nothing a frontend or a dial holds for the old one can reach it. The
    /// file's order does not matter: reordering the entries moves nothing.
    ///
    /// Reloads used to remove every device and add them all back, which gave
    /// the handles out again in a different order and aimed a frontend's
    /// armed delete at another machine (#94).
    pub(crate) fn plan_reload(&self, entries: Vec<ConfigClient>) -> Reload {
        let mut unclaimed: Vec<(ClientHandle, ConfigClient)> = self
            .clients
            .borrow()
            .iter()
            .map(|(h, (c, s))| (h, config_entry(c, s)))
            .collect();
        let mut fresh = Vec::new();
        for entry in entries {
            match unclaimed.iter().position(|(_, e)| *e == entry) {
                Some(at) => {
                    unclaimed.remove(at);
                }
                None => fresh.push(entry),
            }
        }
        Reload {
            stale: unclaimed.into_iter().map(|(h, _)| h).collect(),
            fresh,
        }
    }

    /// Whether `handle` is still a device, and still dials `addr`: the check
    /// a dial makes before it writes what it found back onto the device.
    pub(crate) fn targets(&self, handle: ClientHandle, addr: SocketAddr) -> bool {
        self.clients
            .borrow()
            .get(handle)
            .is_some_and(|(c, s)| c.port == addr.port() && s.ips.contains(&addr.ip()))
    }

    /// Whether `handle` is a device and is switched on.
    pub(crate) fn is_on(&self, handle: ClientHandle) -> bool {
        self.clients
            .borrow()
            .get(handle)
            .is_some_and(|(_, s)| s.active)
    }

    /// The devices `ip` is an address of: one of those it dials, or the one
    /// its connection is open to.
    pub(crate) fn handles_with_ip(&self, ip: std::net::IpAddr) -> Vec<ClientHandle> {
        self.clients
            .borrow()
            .iter()
            .filter(|(_, (c, s))| {
                c.fix_ips.contains(&ip)
                    || s.ips.contains(&ip)
                    || s.active_addr.is_some_and(|a| a.ip() == ip)
            })
            .map(|(h, _)| h)
            .collect()
    }

    /// The devices whose connection is open to `addr`.
    pub(crate) fn handles_at(&self, addr: SocketAddr) -> Vec<ClientHandle> {
        self.clients
            .borrow()
            .iter()
            .filter(|(_, (_, s))| s.active_addr == Some(addr))
            .map(|(h, _)| h)
            .collect()
    }

    /// returns all clients that are currently active
    pub(crate) fn active_clients(&self) -> Vec<ClientHandle> {
        self.clients
            .borrow()
            .iter()
            .filter(|(_, (_, s))| s.active)
            .map(|(h, _)| h)
            .collect()
    }

    pub(crate) fn set_active_addr(&self, handle: ClientHandle, addr: Option<SocketAddr>) {
        let mut clients = self.clients.borrow_mut();
        if addr.is_none() {
            clients.answered.remove(&handle);
        }
        if let Some((_, s)) = clients.get_mut(handle) {
            s.active_addr = addr;
        }
    }

    /// `handle`'s peer answered a ping, saying whether it injects input.
    /// Returns whether this changed `alive`, as [`Self::set_alive`] does.
    pub(crate) fn answered_ping(&self, handle: ClientHandle, alive: bool) -> bool {
        {
            let mut clients = self.clients.borrow_mut();
            if clients.entries.contains_key(&handle) {
                clients.answered.insert(handle);
            }
        }
        self.set_alive(handle, alive)
    }

    /// Whether `handle`'s peer has answered a ping on its current link.
    pub(crate) fn answered(&self, handle: ClientHandle) -> bool {
        self.clients.borrow().answered.contains(&handle)
    }

    /// Returns whether this actually changed `alive`.
    ///
    /// The caller republishes on a change and stays quiet otherwise: pongs
    /// arrive about twice a second per client, and the frontend only needs to
    /// hear when the answer is different. Without a signal at all, the sender's
    /// row keeps whatever it learned first — so a peer whose input emulation
    /// was broken and has since recovered still reads "not accepting input",
    /// forever, because nothing republishes the state that says otherwise.
    pub(crate) fn set_alive(&self, handle: ClientHandle, alive: bool) -> bool {
        if let Some((_, s)) = self.clients.borrow_mut().get_mut(handle) {
            return std::mem::replace(&mut s.alive, alive) != alive;
        }
        false
    }

    pub(crate) fn set_peer_commit(&self, handle: ClientHandle, commit: Option<[u8; 8]>) {
        if let Some((_, s)) = self.clients.borrow_mut().get_mut(handle) {
            s.peer_commit = commit;
        }
    }

    /// Whether the machine `handle` is pinned to refused this machine as one
    /// it holds no pairing with (#184). `true` when that changed.
    pub(crate) fn set_removed_by_peer(&self, handle: ClientHandle, removed: bool) -> bool {
        match self.clients.borrow_mut().get_mut(handle) {
            Some((_, s)) if s.removed_by_peer != removed => {
                s.removed_by_peer = removed;
                true
            }
            _ => false,
        }
    }

    /// Whether the machine `handle` is pinned to dials this one to be driven
    /// by it (#15). `true` when that changed.
    pub(crate) fn set_dials_us(&self, handle: ClientHandle, dials_us: bool) -> bool {
        match self.clients.borrow_mut().get_mut(handle) {
            Some((_, s)) if s.dials_us != dials_us => {
                s.dials_us = dials_us;
                true
            }
            _ => false,
        }
    }

    pub(crate) fn set_peer_caps(&self, handle: ClientHandle, caps: Option<u32>) {
        if let Some((_, s)) = self.clients.borrow_mut().get_mut(handle) {
            s.peer_caps = caps;
        }
    }

    /// Set the pin outright. A dial pins through [`Self::pin`].
    #[cfg(test)]
    pub(crate) fn set_peer_fingerprint(&self, handle: ClientHandle, fingerprint: Option<String>) {
        let mut clients = self.clients.borrow_mut();
        clients.refused_as.remove(&handle);
        if let Some((_, s)) = clients.get_mut(handle) {
            s.peer_fingerprint = fingerprint;
        }
    }

    /// Pin `handle` to the machine that proved `fingerprint` on its dial,
    /// unless another device already dials that machine, or `handle` is
    /// pinned to another machine already: then nothing is pinned, and the
    /// refusal says which. Otherwise returns whether the pin is new.
    ///
    /// One device per machine. The same machine added twice, once by name
    /// and once by address, made one card whose name came from one entry and
    /// whose buttons acted on the other (#12). A config saved before this can
    /// still hold two devices pinned to one machine: only the one added
    /// first dials it.
    ///
    /// Never another machine in place of the one pinned: a dial begun while
    /// the device was pinned to none can land after its machine's dial-in
    /// pinned it (#257). Only revoking the pin clears it for another.
    pub(crate) fn pin(
        &self,
        handle: ClientHandle,
        fingerprint: String,
    ) -> Result<bool, PinRefused> {
        let mut clients = self.clients.borrow_mut();
        if let Some(pin) = clients
            .get(handle)
            .and_then(|(_, s)| s.peer_fingerprint.clone())
            .filter(|pin| !pin.eq_ignore_ascii_case(&fingerprint))
        {
            return Err(PinRefused::PinnedElsewhere(pin));
        }
        if let Some(first) = clients.dialler_of(&fingerprint).filter(|&h| h != handle) {
            if clients.entries.contains_key(&handle) {
                clients.refused_as.insert(handle, fingerprint);
            }
            return Err(PinRefused::Dialled(first));
        }
        clients.refused_as.remove(&handle);
        clients.answered_as.remove(&handle);
        Ok(clients.get_mut(handle).is_some_and(|(_, s)| {
            let new = s.peer_fingerprint.as_deref() != Some(fingerprint.as_str());
            s.peer_fingerprint = Some(fingerprint);
            new
        }))
    }

    /// Record that `handle`'s own dial reached the machine that proved
    /// `fingerprint` at `addr`, or, with `None`, that it reached no one
    /// machine. A later read replaces an earlier one.
    pub(crate) fn set_answered_as(
        &self,
        handle: ClientHandle,
        answered: Option<(SocketAddr, String)>,
    ) {
        let mut clients = self.clients.borrow_mut();
        match answered {
            Some(answered) if clients.entries.contains_key(&handle) => {
                clients.answered_as.insert(handle, answered);
            }
            _ => {
                clients.answered_as.remove(&handle);
            }
        }
    }

    /// The device a machine that dialled this one to be driven goes to,
    /// and whether it was pinned to that machine just now (#257).
    ///
    /// The device pinned to `fingerprint`, if one is. Otherwise the device
    /// pinned to no machine whose own dial reached that machine, which
    /// proved its key there, at an address the device still dials: the
    /// first added when several did. It is pinned to it here, as its own
    /// handshake would have pinned it: the device is the one the person
    /// added for the machine at that address, and the dial-in proved the
    /// same key. `None` when no device is either. Never found by the
    /// address the dial-in came from.
    ///
    /// Pinned whether or not it is switched on: the pin says which machine
    /// the device is, and a device switched off is still that machine's
    /// entry. Its link is then refused for being off, as any device's is.
    pub(crate) fn claim_for_dial_in(&self, fingerprint: &str) -> Option<(ClientHandle, bool)> {
        if let Some(&pinned) = self.every_pinned_to(fingerprint).first() {
            return Some((pinned, false));
        }
        let reached = {
            let clients = self.clients.borrow();
            let reached: Vec<ClientHandle> = clients
                .answered_as
                .iter()
                .filter(|(_, (_, fp))| fp.eq_ignore_ascii_case(fingerprint))
                .filter(|(&h, (at, _))| {
                    clients.get(h).is_some_and(|(c, s)| {
                        s.peer_fingerprint.is_none()
                            && c.port == at.port()
                            && s.ips.contains(&at.ip())
                    })
                })
                .map(|(&h, _)| h)
                .collect();
            if reached.len() > 1 {
                log::info!(
                    "clients {reached:?} each read {fingerprint} on their own dial; the first \
                     added is pinned to it"
                );
            }
            reached.first().copied()
        }?;
        self.pin(reached, fingerprint.to_string())
            .ok()
            .map(|new| (reached, new))
    }

    /// The machine `handle`'s own dial last reached, while it is pinned to
    /// none.
    #[cfg(test)]
    pub(crate) fn answered_as(&self, handle: ClientHandle) -> Option<String> {
        self.clients
            .borrow()
            .answered_as
            .get(&handle)
            .map(|(_, fp)| fp.clone())
    }

    /// The device that dials the machine `handle` reached, when that is
    /// another device (#12).
    pub(crate) fn same_machine_as(&self, handle: ClientHandle) -> Option<ClientHandle> {
        let clients = self.clients.borrow();
        let (_, s) = clients.get(handle)?;
        let machine = s
            .peer_fingerprint
            .as_ref()
            .or_else(|| clients.refused_as.get(&handle))?;
        clients.dialler_of(machine).filter(|&h| h != handle)
    }

    /// Every device pinned to the machine `fingerprint`, switched on or off.
    /// [`Self::pinned_to`] is the switched-on ones a connection speaks for.
    pub(crate) fn every_pinned_to(&self, fingerprint: &str) -> Vec<ClientHandle> {
        self.clients
            .borrow()
            .iter()
            .filter(|(_, (_, s))| {
                s.peer_fingerprint
                    .as_deref()
                    .is_some_and(|pin| pin.eq_ignore_ascii_case(fingerprint))
            })
            .map(|(h, _)| h)
            .collect()
    }

    /// The receiver's leaf-cert fingerprint for this client: learned at the
    /// first handshake and saved with the device, or `None` if it has never
    /// connected or trust in its machine was revoked since. A new hostname or
    /// address keeps it (#99). Used to pin the outbound dial (fail closed).
    pub(crate) fn peer_fingerprint(&self, handle: ClientHandle) -> Option<String> {
        self.clients
            .borrow()
            .get(handle)
            .and_then(|(_, s)| s.peer_fingerprint.clone())
    }

    /// Whether the device switch lets clipboard text move between this
    /// machine and the one that proved `fingerprint`: sent to it or applied
    /// from it, over a link either machine opened (#218). `dialled_for` is
    /// the device this machine dialled the link for, `None` for a link the
    /// peer opened.
    ///
    /// Not over a link dialled for a device that is switched off or gone:
    /// its link is its link, whatever its pin says now. Not when any device
    /// switched off is pinned to that fingerprint, even if another entry for
    /// the same machine is on: off fails closed. A rename or a new address
    /// keeps the pin (#99), and the pin is saved with the device, so neither
    /// an edit nor a restart lifts the switch. A device with no pin names no
    /// machine for links it did not dial. The pairing's own clipboard grant
    /// is a separate check, and both have to allow.
    pub(crate) fn switch_allows_clipboard(
        &self,
        fingerprint: &str,
        dialled_for: Option<ClientHandle>,
    ) -> bool {
        let names =
            |pin: Option<&str>| pin.is_some_and(|pin| pin.eq_ignore_ascii_case(fingerprint));
        dialled_for.is_none_or(|handle| self.is_on(handle))
            && !self
                .clients
                .borrow()
                .iter()
                .any(|(_, (_, s))| !s.active && names(s.peer_fingerprint.as_deref()))
    }

    /// Clear the pin on any client currently pinned to `fingerprint`, so its
    /// next dial re-learns identity. Called when trust in that fingerprint is
    /// revoked (`remove_authorized_key`) — e.g. a receiver re-keyed on reinstall
    /// and the operator authorized the new key.
    ///
    /// Returns the handles whose pin was cleared, so the caller can republish
    /// them — otherwise the frontend keeps rendering a fingerprint the daemon
    /// has already dropped.
    pub(crate) fn clear_pins_matching(&self, fingerprint: &str) -> Vec<ClientHandle> {
        let mut cleared = vec![];
        for (h, (_, s)) in self.clients.borrow_mut().iter_mut() {
            if s.peer_fingerprint.as_deref() == Some(fingerprint) {
                s.peer_fingerprint = None;
                cleared.push(h);
            }
        }
        cleared
    }

    /// Capability bits the peer advertised via the Capability handshake, or
    /// `0` if none received yet (older peer / not-yet-negotiated) — so every
    /// gate degrades to the pre-capability behavior.
    pub(crate) fn peer_caps(&self, handle: ClientHandle) -> u32 {
        self.clients
            .borrow()
            .get(handle)
            .and_then(|(_, s)| s.peer_caps)
            .unwrap_or(0)
    }

    pub(crate) fn active_addr(&self, handle: ClientHandle) -> Option<SocketAddr> {
        self.clients
            .borrow()
            .get(handle)
            .and_then(|(_, s)| s.active_addr)
    }

    pub(crate) fn alive(&self, handle: ClientHandle) -> bool {
        self.clients
            .borrow()
            .get(handle)
            .map(|(_, s)| s.alive)
            .unwrap_or(false)
    }

    pub(crate) fn get_port(&self, handle: ClientHandle) -> Option<u16> {
        self.clients.borrow().get(handle).map(|(c, _)| c.port)
    }

    pub(crate) fn get_ips(&self, handle: ClientHandle) -> Option<HashSet<IpAddr>> {
        self.clients
            .borrow()
            .get(handle)
            .map(|(_, s)| s.ips.clone())
    }
}

/// A device as its `[[clients]]` entry reads: what `save_config` writes, and
/// what a reload compares the file against.
pub(crate) fn config_entry(config: &ClientConfig, state: &ClientState) -> ConfigClient {
    ConfigClient {
        label: config.label.clone(),
        ips: HashSet::from_iter(config.fix_ips.iter().copied()),
        hostname: config.hostname.clone(),
        port: config.port,
        pos: config.pos,
        active: state.active,
        enter_hook: config.cmd.clone(),
        fingerprint: state.peer_fingerprint.clone(),
        geometry: config.geometry,
    }
}

#[cfg(test)]
mod reload_permutation {
    //! A config reload must not move a handle onto another device.
    //!
    //! #94: the reload removed every client and re-added them from the file.
    //! `Slab`'s free list is LIFO, so removing 0,1,2 and re-inserting three
    //! entries handed back 2,1,0: the mapping was **reversed**, and reversed
    //! again on the next reload. Resetting the allocator fixed that one order
    //! and left the rest: a file whose entries were reordered still renumbered
    //! every device.
    //!
    //! That matters because a frontend holds a handle between showing a device
    //! and acting on it, and `Delete` revokes the device's fingerprint. An
    //! external write to `config.toml` (a hand edit, an editor save, a synced
    //! home directory) is the reachable trigger; hops' own saves unwatch first.
    //!
    //! These drive `plan_reload`, the function the service's reload applies;
    //! `tests/device_edits.rs` drives the reload itself, through the daemon.

    use super::*;

    fn entry(name: &str) -> ConfigClient {
        ConfigClient {
            label: None,
            ips: HashSet::new(),
            hostname: Some(name.to_string()),
            port: hops_ipc::DEFAULT_PORT,
            pos: Position::default(),
            active: false,
            enter_hook: None,
            fingerprint: None,
            geometry: None,
        }
    }

    fn seed(m: &ClientManager, names: &[&str]) -> Vec<ClientHandle> {
        names.iter().map(|n| m.add_with_config(entry(n))).collect()
    }

    fn mapping(m: &ClientManager) -> Vec<(ClientHandle, Option<String>)> {
        m.get_client_states()
            .into_iter()
            .map(|(h, c, _)| (h, c.hostname))
            .collect()
    }

    /// What the service's reload does with a plan.
    fn reload(m: &ClientManager, names: &[&str]) {
        let plan = m.plan_reload(names.iter().map(|n| entry(n)).collect());
        for h in plan.stale {
            m.remove_client(h);
        }
        for c in plan.fresh {
            m.add_with_config(c);
        }
    }

    // LEDGER T2 | class B | 1 return value: ClientManager::plan_reload, 6 struct state after applying it
    #[test]
    fn a_reload_does_not_renumber_the_devices() {
        let m = ClientManager::default();
        seed(&m, &["A", "B", "C"]);
        let before = mapping(&m);
        reload(&m, &["A", "B", "C"]);
        assert_eq!(
            mapping(&m),
            before,
            "a config reload that changed nothing renumbered the devices. A \
             frontend that armed \"delete handle 0\" before the reload now \
             aims it at a different machine (#94)."
        );
    }

    // LEDGER T2 | class B | 1 return value: ClientManager::plan_reload, 6 struct state after applying it
    /// And it must not alternate. "It stabilises after two reloads" would still
    /// be wrong half the time; the point is that it never moves at all.
    #[test]
    fn repeated_reloads_do_not_alternate() {
        let m = ClientManager::default();
        seed(&m, &["A", "B", "C", "D"]);
        let before = mapping(&m);
        for i in 1..=4 {
            reload(&m, &["A", "B", "C", "D"]);
            assert_eq!(mapping(&m), before, "mapping moved on reload {i}");
        }
    }

    // LEDGER T3 | class B | 1 return value: ClientManager::plan_reload
    /// The case #134 left open: the same entries in another order.
    #[test]
    fn a_reordered_config_keeps_every_handle_on_its_device() {
        let m = ClientManager::default();
        seed(&m, &["A", "B", "C"]);
        let plan = m.plan_reload(vec![entry("C"), entry("A"), entry("B")]);
        assert_eq!(
            (plan.stale, plan.fresh.len()),
            (vec![], 0),
            "(devices replaced, devices added) for a config whose entries were \
             only reordered. Nothing about any device changed, so nothing may \
             move: a replaced device's handle is one a frontend may be about to \
             delete."
        );
    }

    // LEDGER T4 | class B | 1 return value: ClientManager::plan_reload, 6 struct state after applying it
    /// An edited entry is a different device as far as the daemon can tell,
    /// so it replaces the old one under a handle nothing has held.
    #[test]
    fn an_edited_entry_gets_a_handle_never_used_before() {
        let m = ClientManager::default();
        let handles = seed(&m, &["A", "B"]);
        let plan = m.plan_reload(vec![entry("A"), entry("B2")]);
        assert_eq!(plan.stale, vec![handles[1]], "B's entry was edited");
        reload(&m, &["A", "B2"]);
        let after = mapping(&m);
        assert_eq!(after[0], (handles[0], Some("A".to_string())), "A untouched");
        assert!(
            !handles.contains(&after[1].0),
            "the edited entry came back under a handle already used ({:?}), so \
             a delete or a dial held for the old entry reaches the new one",
            after[1].0
        );
    }
}

#[cfg(test)]
mod alive_transitions {
    //! A sender kept saying "not accepting input" about a peer that had recovered.
    //!
    //! `alive` is written by the transport task on every pong — about twice a
    //! second per client — and nothing republished the client after its first
    //! publication. So whatever the sender learned when the link came up was
    //! what it kept showing. A receiver whose input emulation was genuinely
    //! broken, then fixed, still read as refusing, indefinitely.
    //!
    //! The fix is a republish on CHANGE, which needs `set_alive` to say whether
    //! anything changed. Republishing on every pong instead would put 2 IPC
    //! messages per second per client on the wire to say nothing.

    use super::*;

    #[test]
    fn only_a_change_is_worth_republishing() {
        let m = ClientManager::default();
        let h = m.add_client();

        assert!(
            m.set_alive(h, true),
            "false -> true is a change: this is the peer coming up, and the \
             frontend has to hear it"
        );
        assert!(
            !m.set_alive(h, true),
            "true -> true is a pong repeating itself. Reporting it would put \
             two IPC messages a second per client on the wire to say nothing \
             changed."
        );
        assert!(
            m.set_alive(h, false),
            "true -> false is the peer going away, and must reach the frontend"
        );
        assert!(!m.set_alive(h, false));
    }

    #[test]
    fn the_value_is_actually_stored() {
        let m = ClientManager::default();
        let h = m.add_client();
        m.set_alive(h, true);
        assert_eq!(
            m.get_state(h).map(|(_, s)| s.alive),
            Some(true),
            "reporting the transition must not come at the cost of recording it"
        );
    }

    // LEDGER T115-13 | class B | 6 struct state: ClientManager::answered_ping, set_active_addr, answered
    /// A peer answered on one link has said nothing on the next: until it
    /// answers there, `alive` false is silence, not a refusal (#115).
    #[test]
    fn an_answer_is_forgotten_with_the_link_it_came_on() {
        let m = ClientManager::default();
        let h = m.add_client();
        let addr = "192.0.2.1:4242".parse().expect("addr");
        m.set_active_addr(h, Some(addr));
        assert!(!m.answered(h), "a link nobody has answered on yet");

        m.answered_ping(h, false);
        assert!(m.answered(h), "the peer answered a ping");
        assert_eq!(m.get_state(h).map(|(_, s)| s.alive), Some(false));

        m.set_active_addr(h, None);
        m.set_active_addr(h, Some(addr));
        assert!(
            !m.answered(h),
            "an answer given on a link that went down was kept for the next one"
        );
    }

    #[test]
    fn an_unknown_handle_is_not_a_change() {
        let m = ClientManager::default();
        assert!(
            !m.set_alive(9999, true),
            "a handle that does not exist changed nothing; republishing it \
             would emit NoSuchClient at the pong rate"
        );
    }
}

#[cfg(test)]
mod handles_are_never_reused {
    //! A handle names one device for as long as the daemon runs (#97).
    //!
    //! Async work holds a handle across an await: a dial reads the device's
    //! address, waits for the handshake, then writes what it learned back
    //! through the handle. If a freed handle is handed to the next device, that
    //! late write lands on a different machine's entry.

    use super::*;

    // LEDGER T1 | class B | 6 struct state: ClientManager::add_client, remove_client, set_peer_fingerprint, set_active_addr
    #[test]
    fn a_write_through_a_removed_handle_changes_no_other_device() {
        let m = ClientManager::default();
        let deleted = m.add_client();
        assert!(m.remove_client(deleted).is_some(), "precondition");
        let added = m.add_client();

        // A dial for the deleted device finishing late.
        m.set_peer_fingerprint(deleted, Some("aa".repeat(32)));
        m.set_active_addr(deleted, Some("192.0.2.1:4242".parse().expect("addr")));

        let (_, s) = m.get_state(added).expect("the added device");
        assert_eq!(
            (added == deleted, s.peer_fingerprint, s.active_addr),
            (false, None, None),
            "(the handle was reused, pin, address) of a device added after \
             another was deleted. A reused handle lets a late write for the \
             deleted device land on the new one."
        );
    }
}

#[cfg(test)]
mod the_switch_gates_clipboard_by_fingerprint {
    //! Off means off (#218): no clipboard moves to or from a machine a device
    //! pinned to it is switched off for. These ask the one function both
    //! directions ask; `clipboard::clipboard_follows_the_switch` watches the
    //! text itself.

    use super::*;

    const A: &str = "aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa";
    const B: &str = "bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb";

    fn device(m: &ClientManager, pin: Option<&str>, on: bool) -> ClientHandle {
        m.add_with_config(ConfigClient {
            label: None,
            ips: HashSet::new(),
            hostname: None,
            port: hops_ipc::DEFAULT_PORT,
            pos: Position::default(),
            active: on,
            enter_hook: None,
            fingerprint: pin.map(str::to_string),
            geometry: None,
        })
    }

    // LEDGER T2180 | class B | 1 return value: ClientManager::switch_allows_clipboard
    #[test]
    fn a_machine_switched_off_under_any_of_its_entries_gets_no_clipboard() {
        let m = ClientManager::default();
        let a = device(&m, Some(A), true);
        device(&m, Some(B), true);
        assert!(
            m.switch_allows_clipboard(A, None) && m.switch_allows_clipboard(B, None),
            "a device that is on stopped clipboard"
        );

        m.deactivate_client(a);
        assert_eq!(
            (
                m.switch_allows_clipboard(A, None),
                m.switch_allows_clipboard(B, None)
            ),
            (false, true),
            "(switched off, still on): switching one device off must stop its \
             clipboard and only its"
        );

        // A second entry for the same machine, switched on, does not reopen it.
        device(&m, Some(A), true);
        assert!(
            !m.switch_allows_clipboard(A, None),
            "one entry for a machine is on and another is off, and clipboard \
             flowed: off has to fail closed"
        );

        // A device with no pin names no machine, except over a link dialled
        // for it, which is its link whatever its pin says.
        const C: &str = "cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc:cc";
        let unpinned = device(&m, None, false);
        m.activate_client(a);
        assert!(
            m.switch_allows_clipboard(A, None) && m.switch_allows_clipboard(A, Some(a)),
            "switching the device back on left its clipboard stopped"
        );
        assert!(
            m.switch_allows_clipboard(C, None),
            "a device with no pin, switched off, stopped clipboard with a machine \
             no device names"
        );
        assert!(
            !m.switch_allows_clipboard(C, Some(unpinned)),
            "clipboard moved over a link dialled for a device that is switched \
             off, because the device had lost its pin"
        );
        m.remove_client(unpinned);
        assert!(
            !m.switch_allows_clipboard(C, Some(unpinned)),
            "clipboard moved over a link dialled for a device that is gone"
        );
    }
}

#[cfg(test)]
mod one_device_dials_each_machine {
    //! The same machine added twice made one card whose name came from one
    //! entry and whose buttons acted on the other (#12). A dial that reaches
    //! a machine another device already dials now pins nothing and closes,
    //! so the card, its switch and its delete all name one entry.

    use std::{
        net::{IpAddr, Ipv4Addr},
        time::Duration,
    };

    use hops_proto::ProtoEvent;

    use super::*;
    use crate::test_harness::{Dialer, Door, dialer, door, machine, run_local, trust, wait_until};
    use crate::trust::Caps;

    const PATIENCE: Duration = Duration::from_secs(10);

    /// Dial `handle` and wait until its link is up or `door` saw a
    /// connection closed.
    async fn dialled(d: &Dialer, door: &Door, handle: ClientHandle) {
        let closed = door.closed();
        let _ = d.conn.send(ProtoEvent::Ping, handle).await;
        let started = tokio::time::Instant::now();
        while door.closed() == closed
            && d.conn.active_addr(handle).is_none()
            && started.elapsed() < PATIENCE
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Another device at the address the dialer's device dials.
    fn another_entry(d: &Dialer, door: &Door, pin: Option<String>) -> ClientHandle {
        let handle = d.clients.add_with_config(ConfigClient {
            label: None,
            ips: HashSet::from([IpAddr::V4(Ipv4Addr::LOCALHOST)]),
            hostname: Some("desk mac".into()),
            port: door.port,
            pos: Position::Right,
            active: true,
            enter_hook: None,
            fingerprint: pin,
            geometry: None,
        });
        assert!(d.clients.is_on(handle), "precondition");
        handle
    }

    // LEDGER T9903 | class B | 6 struct state: ClientManager after LanMouseConnection::send's dial, 2 connection closed at a real QUIC receiver
    #[test]
    fn a_second_device_for_a_machine_already_dialled_pins_nothing_and_keeps_no_link() {
        run_local(async {
            let (sender, desk) = (machine(), machine());
            let answering = door(&desk);
            answering.open();
            let d = dialer(
                &sender,
                trust(&sender, &[&desk], Caps::OUTBOUND),
                answering.port,
                Position::Left,
            );
            dialled(&d, &answering, d.handle).await;
            assert_eq!(
                (
                    d.clients.peer_fingerprint(d.handle),
                    d.conn.active_addr(d.handle).is_some()
                ),
                (Some(desk.fingerprint.clone()), true),
                "precondition: the first device is linked and pinned to the desk"
            );

            // Added again by address, and never connected: no pin yet.
            let again = another_entry(&d, &answering, None);
            dialled(&d, &answering, again).await;
            assert_eq!(
                (
                    d.clients.peer_fingerprint(again),
                    d.conn.active_addr(again).is_some(),
                    d.clients.same_machine_as(again),
                ),
                (None, false, Some(d.handle)),
                "(pin, linked, the device already dialling that machine): the desk \
                 was added a second time. The second device has to pin nothing and \
                 keep no link, or one card shows the name of one and acts on the \
                 other (#12)"
            );

            // A config saved before this carries both pins. Only the device
            // added first dials the machine.
            let saved = another_entry(&d, &answering, Some(desk.fingerprint.clone()));
            dialled(&d, &answering, saved).await;
            assert_eq!(
                (
                    d.conn.active_addr(saved).is_some(),
                    d.clients.same_machine_as(saved)
                ),
                (false, Some(d.handle)),
                "(linked, the device already dialling that machine): two saved \
                 devices pinned to one machine both dialled it"
            );
            wait_until("the first device to stay linked", PATIENCE, || {
                d.conn.active_addr(d.handle).is_some()
            })
            .await;
        });
    }

    // LEDGER T257-14 | class B | 6 struct state: ClientManager after LanMouseConnection::send's dial, 2 connection closed at a real QUIC receiver
    /// A device pinned to no machine dials its address. While the dial
    /// waits, the machine it was added for dials in and the device is
    /// pinned to it (#257). The dial then reaches another machine this one
    /// may drive: it keeps no link and the pin stays, rather than the device
    /// becoming the machine its dial happened to reach.
    #[test]
    fn a_dial_that_lands_after_its_device_was_pinned_elsewhere_keeps_the_pin() {
        run_local(async {
            let (sender, desk, laptop) = (machine(), machine(), machine());
            let answering = door(&laptop);
            let d = dialer(
                &sender,
                trust(&sender, &[&desk, &laptop], Caps::OUTBOUND),
                answering.port,
                Position::Left,
            );
            assert_eq!(d.clients.peer_fingerprint(d.handle), None, "precondition");

            let _ = d.conn.send(ProtoEvent::Ping, d.handle).await;
            wait_until("the dial to reach the shut door", PATIENCE, || {
                answering.knocks() > 0
            })
            .await;
            // What the desk's dial-in does while this dial waits.
            d.clients
                .pin(d.handle, desk.fingerprint.clone())
                .expect("precondition: the device was pinned to no machine");

            let closed = answering.closed();
            answering.open();
            wait_until("the dial to land", PATIENCE, || {
                answering.closed() > closed || d.conn.active_addr(d.handle).is_some()
            })
            .await;
            assert_eq!(
                (
                    d.clients.peer_fingerprint(d.handle),
                    d.conn.active_addr(d.handle).is_some(),
                ),
                (Some(desk.fingerprint.clone()), false),
                "(pin, linked): a dial begun before the device was pinned replaced its \
                 pin with the machine it reached, and kept a link to it"
            );
        });
    }
}

#[cfg(test)]
mod a_dial_in_goes_to_the_device_that_reached_it {
    //! Two machines each added the other, and the pairing finished on the
    //! other machine's dial. Its dial back to be driven made a second device
    //! here, unnamed and at a free edge, while the device the person added
    //! stayed unpaired (#257). The device whose own dial read that machine's
    //! fingerprint is the one its dial-in goes to.

    use super::*;

    const X: &str = "aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa";
    const Y: &str = "bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb";

    /// Where [`added`] dials it.
    fn its_address() -> SocketAddr {
        SocketAddr::new("192.0.2.7".parse().expect("ip"), hops_ipc::DEFAULT_PORT)
    }

    /// The machine that proved `fp` at the device's address.
    fn at(fp: &str) -> Option<(SocketAddr, String)> {
        Some((its_address(), fp.to_string()))
    }

    /// A device as add device leaves it: named, at an edge and an address,
    /// switched on, pinned to `pin`.
    fn added(m: &ClientManager, name: &str, pos: Position, pin: Option<&str>) -> ClientHandle {
        m.add_with_config(ConfigClient {
            label: Some(name.to_string()),
            ips: HashSet::from(["192.0.2.7".parse().expect("ip")]),
            hostname: None,
            port: hops_ipc::DEFAULT_PORT,
            pos,
            active: true,
            enter_hook: None,
            fingerprint: pin.map(str::to_string),
            geometry: None,
        })
    }

    // LEDGER T257-1 | class B | 1 return value + 6 struct state: ClientManager::claim_for_dial_in after set_answered_as
    #[test]
    fn the_device_whose_dial_read_the_machine_is_pinned_to_it_and_no_other_is_made() {
        let m = ClientManager::default();
        let desk = added(&m, "desk", Position::Left, None);
        m.set_answered_as(desk, at(X));
        let before = m.get_client_states().len();

        assert_eq!(
            m.claim_for_dial_in(X),
            Some((desk, true)),
            "(device, pinned just now) for a dial-in from the machine the desk's own \
             dial read. None makes the service add a second device for it (#257)."
        );
        let (c, s) = m.get_state(desk).expect("the desk");
        assert_eq!(
            (
                s.peer_fingerprint.as_deref(),
                c.label.as_deref(),
                c.pos,
                c.fix_ips.len(),
                m.get_client_states().len(),
            ),
            (Some(X), Some("desk"), Position::Left, 1, before),
            "(pin, name, edge, addresses, devices): the device the person added has to \
             become the paired one, as they made it"
        );
        assert_eq!(
            m.claim_for_dial_in(X),
            Some((desk, false)),
            "pinned already"
        );
    }

    // LEDGER T257-2 | class B | 1 return value: ClientManager::claim_for_dial_in
    #[test]
    fn with_no_device_that_reached_the_machine_there_is_none_to_claim() {
        let m = ClientManager::default();
        let desk = added(&m, "desk", Position::Left, None);
        assert_eq!(
            m.claim_for_dial_in(X),
            None,
            "a device whose dial read nothing was claimed by a machine that dialled in"
        );

        m.set_answered_as(desk, at(Y));
        assert_eq!(
            m.claim_for_dial_in(X),
            None,
            "a device whose dial read another machine was claimed by this one"
        );
        assert_eq!(
            m.peer_fingerprint(desk),
            None,
            "a dial-in from another machine pinned the device"
        );
    }

    // LEDGER T257-3 | class B | 1 return value + 6 struct state: ClientManager::claim_for_dial_in
    #[test]
    fn a_device_pinned_to_the_machine_wins_over_one_that_only_reached_it() {
        let m = ClientManager::default();
        let reached = added(&m, "added again", Position::Left, None);
        m.set_answered_as(reached, at(X));
        let pinned = added(&m, "desk", Position::Right, Some(X));
        assert_eq!(
            (m.claim_for_dial_in(X), m.peer_fingerprint(reached)),
            (Some((pinned, false)), None),
            "(device claimed, pin of the one that only reached it)"
        );
    }

    // LEDGER T257-4 | class B | 1 return value + 6 struct state: ClientManager::claim_for_dial_in
    /// Two devices that reached one machine: the first added is pinned to
    /// it, and the other is left as it was, a second entry for the machine
    /// that pins nothing (#12).
    #[test]
    fn of_two_devices_that_reached_the_machine_the_first_added_is_claimed() {
        let m = ClientManager::default();
        let first = added(&m, "by name", Position::Left, None);
        let second = added(&m, "by address", Position::Right, None);
        m.set_answered_as(second, at(X));
        m.set_answered_as(first, at(X));
        assert_eq!(
            (m.claim_for_dial_in(X), m.peer_fingerprint(second)),
            (Some((first, true)), None),
            "(device claimed, the other's pin)"
        );
    }

    // LEDGER T257-5 | class B | 1 return value + 6 struct state: ClientManager::set_answered_as, remove_client, pin
    /// What a dial read is what it read last, and is a pin of nothing:
    /// never saved, and gone with the device.
    #[test]
    fn what_a_dial_read_is_its_latest_read_and_no_pin() {
        let m = ClientManager::default();
        let desk = added(&m, "desk", Position::Left, None);
        m.set_answered_as(desk, at(X));
        let (c, s) = m.get_state(desk).expect("the desk");
        assert_eq!(
            (
                s.peer_fingerprint.clone(),
                m.pinned_to(X),
                config_entry(&c, &s).fingerprint
            ),
            (None, vec![], None),
            "(pin, devices pinned, saved fingerprint): a fingerprint read on a refused \
             dial pinned the device or was saved"
        );

        m.set_answered_as(desk, at(Y));
        assert_eq!(
            m.claim_for_dial_in(X),
            None,
            "an earlier read outlived a later one"
        );
        m.set_answered_as(desk, at(X));
        m.set_answered_as(desk, None);
        assert_eq!(
            m.claim_for_dial_in(X),
            None,
            "a read outlived a conflicting one"
        );

        m.set_answered_as(desk, at(X));
        m.remove_client(desk);
        assert_eq!(
            (m.claim_for_dial_in(X), m.answered_as(desk)),
            (None, None),
            "a removed device's read was claimed or kept"
        );
        m.set_answered_as(desk, at(X));
        assert_eq!(
            m.answered_as(desk),
            None,
            "a read recorded for a removed device"
        );
    }

    // LEDGER T257-8 | class B | 1 return value: ClientManager::claim_for_dial_in after set_fix_ips, set_port, set_dns_ips, set_hostname
    /// A read names the machine at the address it was read at. Once the
    /// device no longer dials that address, by any edit or lookup, the read
    /// claims nothing; while it still does, it claims what it read.
    #[test]
    fn a_read_claims_nothing_once_the_device_no_longer_dials_where_it_was_read() {
        let other_ip: IpAddr = "192.0.2.9".parse().expect("ip");
        type Edit = fn(&ClientManager, ClientHandle);
        let edits: [(&str, Edit); 3] = [
            ("a new address", |m, h| {
                m.set_fix_ips(h, vec!["192.0.2.9".parse().expect("ip")])
            }),
            ("a new port", |m, h| {
                m.set_port(h, hops_ipc::DEFAULT_PORT + 1)
            }),
            ("a new name", |m, h| {
                m.set_fix_ips(h, vec![]);
                m.set_hostname(h, Some("desk.local".into()));
            }),
        ];
        for (what, edit) in edits {
            let m = ClientManager::default();
            let desk = added(&m, "desk", Position::Left, None);
            m.set_answered_as(desk, at(X));
            edit(&m, desk);
            assert_eq!(m.claim_for_dial_in(X), None, "a read outlived {what}");
        }

        // Dialled by name: the name is looked up again and again, and a
        // read lasts only while the name resolves to where it was made.
        let m = ClientManager::default();
        let desk = added(&m, "desk", Position::Left, None);
        m.set_fix_ips(desk, vec![]);
        m.set_hostname(desk, Some("desk.local".into()));
        m.set_dns_ips(desk, vec![its_address().ip()]);
        m.set_answered_as(desk, at(X));
        m.set_dns_ips(desk, vec![other_ip]);
        assert_eq!(
            m.claim_for_dial_in(X),
            None,
            "a read outlived a lookup that resolved elsewhere"
        );
        m.set_dns_ips(desk, vec![its_address().ip(), other_ip]);
        assert_eq!(
            m.claim_for_dial_in(X),
            Some((desk, true)),
            "a read was dropped while the device still dials where it was made"
        );
    }
}
