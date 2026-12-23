//! Spanning tree CRDT router.
//!
//! Implements greedy routing over a spanning tree embedding using ed25519 keys.
//! The tree is maintained as a soft-state CRDT with gossip protocol.
//!
//! Key algorithms:
//! - Root election: lexicographically smallest ed25519 key
//! - Parent selection: minimize (tree_distance_to_root × link_latency)
//! - Greedy routing: forward to neighbor closest in tree-space to destination
//! - Announcements: gossip ancestry info to peers

use rustc_hash::{FxHashMap as HashMap, FxHashSet as HashSet};
use std::time::{Duration, Instant};

use crate::bloom::Blooms;
use crate::crypto::{Crypto, PublicKey, Sig};
use crate::pathfinder::Pathfinder;
use crate::wire::{self, PeerPort};

/// Unknown latency sentinel (high but won't overflow in multiplication).
/// Same value as Go's `time.Duration(^uint32(0))` ≈ 4.29s, so the cost of a
/// not-yet-measured link (4294) matches Go during parent selection.
const UNKNOWN_LATENCY: Duration = Duration::from_nanos(u32::MAX as u64);

// ---------------------------------------------------------------------------
// Router-level types
// ---------------------------------------------------------------------------

/// Unique identifier for a peer connection.
pub(crate) type PeerId = u64;

/// Stored tree state for a known node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RouterInfo {
    pub parent: PublicKey,
    pub seq: u64,
    pub nonce: u64,
    pub port: PeerPort,
    pub psig: Sig,
    pub sig: Sig,
}

impl RouterInfo {
    /// Reconstruct announcement from stored info.
    pub fn get_announce(&self, key: PublicKey) -> RouterAnnounce {
        RouterAnnounce {
            key,
            parent: self.parent,
            seq: self.seq,
            nonce: self.nonce,
            port: self.port,
            psig: self.psig,
            sig: self.sig,
        }
    }
}

/// A tree announcement message (internal representation).
#[derive(Clone, Debug)]
pub(crate) struct RouterAnnounce {
    pub key: PublicKey,
    pub parent: PublicKey,
    pub seq: u64,
    pub nonce: u64,
    pub port: PeerPort,
    pub psig: Sig,
    pub sig: Sig,
}

impl RouterAnnounce {
    /// Compute bytes for the signature: node || parent || seq || nonce || port
    pub fn bytes_for_sig(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + 32 + 20);
        out.extend_from_slice(&self.key);
        out.extend_from_slice(&self.parent);
        wire::encode_uvarint(&mut out, self.seq);
        wire::encode_uvarint(&mut out, self.nonce);
        wire::encode_uvarint(&mut out, self.port);
        out
    }

    /// Verify signatures on the announcement.
    pub fn check(&self) -> bool {
        if self.port == 0 && self.key != self.parent {
            return false;
        }
        let bs = self.bytes_for_sig();
        Crypto::verify(&self.key, &bs, &self.sig)
            && Crypto::verify(&self.parent, &bs, &self.psig)
    }

    /// Convert to wire format.
    pub fn to_wire(&self) -> wire::Announce {
        wire::Announce {
            key: self.key,
            parent: self.parent,
            sig_res: wire::SigRes {
                seq: self.seq,
                nonce: self.nonce,
                port: self.port,
                psig: self.psig,
            },
            sig: self.sig,
        }
    }

    /// Convert from wire format.
    pub fn from_wire(ann: &wire::Announce) -> Self {
        Self {
            key: ann.key,
            parent: ann.parent,
            seq: ann.sig_res.seq,
            nonce: ann.sig_res.nonce,
            port: ann.sig_res.port,
            psig: ann.sig_res.psig,
            sig: ann.sig,
        }
    }
}

/// Minimal peer info needed by the router for routing decisions.
#[derive(Clone, Debug)]
pub(crate) struct PeerEntry {
    pub id: PeerId,
    pub key: PublicKey,
    pub port: PeerPort,
    pub prio: u8,
    pub order: u64,
}

/// Signature request (seq + nonce).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SigReqState {
    pub seq: u64,
    pub nonce: u64,
}

/// Signature response state.
#[derive(Clone, Debug)]
pub(crate) struct SigResState {
    pub seq: u64,
    pub nonce: u64,
    pub port: PeerPort,
    pub psig: Sig,
}

/// Cached root and path (coords) for a node.
#[derive(Clone, Debug)]
pub(crate) struct RouterPath {
    pub root: PublicKey,
    pub path: Vec<PeerPort>,
}

// ---------------------------------------------------------------------------
// Outbound actions: things the router wants the networking layer to do
// ---------------------------------------------------------------------------

/// Actions the router produces that the networking layer must execute.
#[derive(Debug)]
pub(crate) enum RouterAction {
    /// Send a signature request to a specific peer.
    SendSigReq {
        peer_id: PeerId,
        req: wire::SigReq,
    },
    /// Send a signature response to a specific peer.
    SendSigRes {
        peer_id: PeerId,
        res: wire::SigRes,
    },
    /// Send an announcement to a specific peer.
    SendAnnounce {
        peer_id: PeerId,
        ann: wire::Announce,
    },
    /// Send a bloom filter to a specific peer.
    SendBloom {
        peer_id: PeerId,
        bloom: crate::bloom::BloomFilter,
    },
    /// Send traffic to a specific peer.
    SendTraffic {
        peer_id: PeerId,
        traffic: crate::traffic::TrafficPacket,
    },
    /// Send a path notify to a specific peer.
    SendPathNotify {
        peer_id: PeerId,
        notify: wire::PathNotify,
    },
    /// Send a path lookup to a specific peer.
    SendPathLookup {
        peer_id: PeerId,
        lookup: wire::PathLookup,
    },
    /// Send a path broken to a specific peer.
    SendPathBroken {
        peer_id: PeerId,
        broken: wire::PathBroken,
    },
    /// Deliver traffic to the local application.
    DeliverTraffic {
        traffic: crate::traffic::TrafficPacket,
    },
    /// Notify application of new path.
    PathNotifyCallback {
        key: PublicKey,
    },
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// The spanning tree CRDT router.
///
/// Maintains tree state, handles announcements, performs greedy routing,
/// and coordinates bloom filters and path discovery.
pub(crate) struct Router {
    // Identity
    pub crypto: Crypto,

    // Sub-components
    pub pathfinder: Pathfinder,
    pub blooms: Blooms,

    // Peer tracking
    /// All peer connections grouped by public key.
    pub peers: HashMap<PublicKey, HashMap<PeerId, PeerEntry>>,
    /// What info we've sent to each peer (by their key).
    pub sent: HashMap<PublicKey, HashSet<PublicKey>>,
    /// Port -> public key mapping (for tree lookups).
    pub ports: HashMap<PeerPort, PublicKey>,

    // Tree state
    /// Known tree info for each node.
    pub infos: HashMap<PublicKey, RouterInfo>,
    /// When each node's info was last refreshed.
    pub info_times: HashMap<PublicKey, Instant>,
    /// Ancestry info per peer.
    pub ancs: HashMap<PublicKey, Vec<PublicKey>>,
    /// Cached root and path (coords) for each node.
    pub cache: HashMap<PublicKey, RouterPath>,

    // Latency tracking
    pub lags: HashMap<PeerId, Duration>,
    /// Most recent raw SigReq→SigRes RTT per peer, reported as peer latency
    /// (Go's `srrt - srst`). `lags` is the smoothed, penalized value behind cost.
    pub rtts: HashMap<PeerId, Duration>,

    // Signature protocol
    pub requests: HashMap<PublicKey, SigReqState>,
    pub responses: HashMap<PublicKey, SigResState>,
    pub responded: HashSet<PeerId>,
    pub res_seqs: HashMap<PublicKey, u64>,
    pub res_seq_ctr: u64,

    // Flags
    pub refresh: bool,
    pub do_root1: bool,
    pub do_root2: bool,
    pub last_refresh: Instant,
    pub last_status_log: Instant,

    // Config
    pub router_refresh: Duration,
    pub router_timeout: Duration,
    pub path_timeout: Duration,
    pub path_throttle: Duration,
    pub bloom_transform: Option<std::sync::Arc<dyn Fn(PublicKey) -> PublicKey + Send + Sync>>,
}

impl Router {
    pub fn new(crypto: Crypto, config: &crate::config::Config) -> Self {
        let pathfinder = Pathfinder::new(&crypto);
        Self {
            crypto,
            pathfinder,
            blooms: Blooms::new(),
            peers: HashMap::default(),
            sent: HashMap::default(),
            ports: HashMap::default(),
            infos: HashMap::default(),
            info_times: HashMap::default(),
            ancs: HashMap::default(),
            cache: HashMap::default(),
            lags: HashMap::default(),
            rtts: HashMap::default(),
            requests: HashMap::default(),
            responses: HashMap::default(),
            responded: HashSet::default(),
            res_seqs: HashMap::default(),
            res_seq_ctr: 0,
            refresh: false,
            do_root1: false,
            do_root2: true,
            last_refresh: Instant::now(),
            last_status_log: Instant::now(),
            router_refresh: config.router_refresh,
            router_timeout: config.router_timeout,
            path_timeout: config.path_timeout,
            path_throttle: config.path_throttle,
            bloom_transform: config.bloom_transform.clone(),
        }
    }

    // -----------------------------------------------------------------------
    // Maintenance
    // -----------------------------------------------------------------------

    /// Periodic maintenance (called every ~1 second).
    /// Returns a list of actions to execute.
    pub fn do_maintenance(&mut self) -> Vec<RouterAction> {
        let mut actions = Vec::new();

        // Periodic status log (every 60 seconds)
        if self.last_status_log.elapsed() >= Duration::from_secs(60) {
            self.last_status_log = Instant::now();
            let self_key = self.crypto.public_key;
            let (root, coords) = self.get_root_and_path(&self_key);
            let n_broken = self.pathfinder.paths.values().filter(|p| p.broken).count();
            let total_peers: usize = self.peers.values().map(|m| m.len()).sum();
            let unresponded = total_peers.saturating_sub(self.responded.len());
            tracing::debug!(
                "STATUS: root={} coords={:?} peers={} tree_nodes={} paths={}/{} broken rumors={} unresponded={}",
                hex::encode(&root[..8]), coords,
                self.peers.len(), self.infos.len(),
                self.pathfinder.paths.len(), n_broken,
                self.pathfinder.rumors.len(), unresponded
            );
        }

        // Check if it's time to refresh (send periodic SigReq to all peers)
        // This triggers keepalive timers on Go peers and refreshes routing info
        if self.last_refresh.elapsed() >= self.router_refresh {
            tracing::debug!("Router refresh timer fired ({}s elapsed), triggering new SigReq cycle",
                self.last_refresh.elapsed().as_secs());
            self.refresh = true;
            self.last_refresh = Instant::now();
        }

        self.do_root2 = self.do_root2 || self.do_root1;
        self.reset_cache();
        self.update_ancestries();
        actions.extend(self.fix());
        actions.extend(self.send_announces());
        actions.extend(self.blooms_maintenance());
        self.pathfinder.cleanup_expired(self.path_timeout);
        // Retry any rumor still waiting on a path — its reactive lookup may have
        // been lost during convergence and nothing else re-sends it. Throttle each
        // retry by `path_throttle` (via the rumor's own timers, since a pure rumor
        // has no `paths` entry for `do_send_lookup`'s path-level throttle to catch)
        // without extending the rumor's lifetime.
        for dest in self.pathfinder.rumors_needing_retry() {
            let xform = self.blooms.x_key(&dest, &self.bloom_transform);
            if self.pathfinder.should_throttle_rumor_retry(&xform, self.path_throttle) {
                continue;
            }
            self.pathfinder.mark_rumor_retry(&xform);
            actions.extend(self.do_send_lookup(&dest));
        }
        actions
    }

    fn reset_cache(&mut self) {
        self.cache.clear();
    }

    fn update_ancestries(&mut self) {
        let peer_keys: Vec<PublicKey> = self.peers.keys().copied().collect();
        for pkey in peer_keys {
            let anc = self.get_ancestry(&pkey);
            let old = self.ancs.get(&pkey);
            let diff = old.map_or(true, |o| o != &anc);
            if diff {
                self.ancs.insert(pkey, anc);
            }
        }
    }

    fn blooms_maintenance(&mut self) -> Vec<RouterAction> {
        let self_key = self.crypto.public_key;
        let self_parent = self
            .infos
            .get(&self_key)
            .map(|i| i.parent)
            .unwrap_or(self_key);

        // Build parent map for fix_on_tree
        let parent_map: HashMap<PublicKey, PublicKey> = self
            .infos
            .iter()
            .map(|(k, v)| (*k, v.parent))
            .collect();

        let to_send = self.blooms.do_maintenance(
            &self_key,
            &self_parent,
            &parent_map,
            &self.bloom_transform,
        );

        let mut actions = Vec::new();
        for (peer_key, bloom) in to_send {
            if let Some(peers) = self.peers.get(&peer_key) {
                for (_, entry) in peers {
                    actions.push(RouterAction::SendBloom {
                        peer_id: entry.id,
                        bloom: bloom.clone(),
                    });
                }
            }
        }
        actions
    }

    // -----------------------------------------------------------------------
    // Peer management
    // -----------------------------------------------------------------------

    /// Add a peer connection. Returns actions to execute.
    pub fn add_peer(&mut self, entry: PeerEntry) -> Vec<RouterAction> {
        let mut actions = Vec::new();
        let key = entry.key;
        let peer_id = entry.id;

        if !self.peers.contains_key(&key) {
            self.peers.insert(key, HashMap::default());
            self.sent.insert(key, HashSet::default());
            self.ports.insert(entry.port, key);
            self.blooms.add_info(key);
        } else {
            // Send already-sent announcements to new connection
            if let Some(sent_keys) = self.sent.get(&key) {
                let sent_keys: Vec<PublicKey> = sent_keys.iter().copied().collect();
                for k in sent_keys {
                    if let Some(info) = self.infos.get(&k) {
                        actions.push(RouterAction::SendAnnounce {
                            peer_id,
                            ann: info.get_announce(k).to_wire(),
                        });
                    }
                }
            }
        }

        self.peers
            .get_mut(&key)
            .unwrap()
            .insert(entry.id, entry);
        self.lags.insert(peer_id, UNKNOWN_LATENCY);

        // Send sig request
        if !self.requests.contains_key(&key) {
            self.requests.insert(key, self.new_req());
        }
        let req = self.requests[&key].clone();
        self.responded.remove(&peer_id);
        actions.push(RouterAction::SendSigReq {
            peer_id,
            req: wire::SigReq {
                seq: req.seq,
                nonce: req.nonce,
            },
        });

        // Send bloom
        if let Some(bloom) = self.blooms.get_send_bloom(&key) {
            actions.push(RouterAction::SendBloom {
                peer_id,
                bloom,
            });
        }

        actions
    }

    /// Remove a peer connection. Returns actions to execute.
    pub fn remove_peer(&mut self, peer_id: PeerId, key: PublicKey, port: PeerPort) -> Vec<RouterAction> {
        let mut actions = Vec::new();
        self.lags.remove(&peer_id);
        self.responded.remove(&peer_id);
        self.rtts.remove(&peer_id);

        if let Some(peers) = self.peers.get_mut(&key) {
            peers.remove(&peer_id);
            if peers.is_empty() {
                self.peers.remove(&key);
                self.sent.remove(&key);
                self.ports.remove(&port);
                self.requests.remove(&key);
                self.responses.remove(&key);
                self.res_seqs.remove(&key);
                self.ancs.remove(&key);
                self.cache.remove(&key);
                self.blooms.remove_info(&key);
            } else {
                // Resend bloom to remaining peers
                if let Some(bloom) = self.blooms.get_send_bloom(&key) {
                    for (_, entry) in peers.iter() {
                        actions.push(RouterAction::SendBloom {
                            peer_id: entry.id,
                            bloom: bloom.clone(),
                        });
                    }
                }
            }
        }

        actions
    }

    // -----------------------------------------------------------------------
    // Signature protocol
    // -----------------------------------------------------------------------

    fn new_req(&self) -> SigReqState {
        let nonce = rand::random::<u64>();
        let seq = self
            .infos
            .get(&self.crypto.public_key)
            .map_or(0, |i| i.seq)
            + 1;
        SigReqState { seq, nonce }
    }
    
    /// Handle an incoming signature request with explicit req data.
    pub fn handle_request_with_data(&self,peer: &PeerEntry, req: &wire::SigReq) -> RouterAction {
        let res_bytes = Self::sig_res_bytes_for_sig(&peer.key, &self.crypto.public_key, req.seq, req.nonce, peer.port);
        let psig = self.crypto.sign(&res_bytes);

        RouterAction::SendSigRes {
            peer_id: peer.id,
            res: wire::SigRes {
                seq: req.seq,
                nonce: req.nonce,
                port: peer.port,
                psig,
            },
        }
    }

    /// Verify a signature response from `parent` for `node`. Port 0 is only valid
    /// for a root's self-announce, matching `RouterAnnounce::check`.
    pub(crate) fn check_sig_res(res: &wire::SigRes, node: &PublicKey, parent: &PublicKey) -> bool {
        if res.port == 0 && node != parent {
            return false;
        }
        let bs = Self::sig_res_bytes_for_sig(node, parent, res.seq, res.nonce, res.port);
        Crypto::verify(parent, &bs, &res.psig)
    }

    fn sig_res_bytes_for_sig(node: &PublicKey, parent: &PublicKey, seq: u64, nonce: u64, port: PeerPort) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + 32 + 20);
        out.extend_from_slice(node);
        out.extend_from_slice(parent);
        wire::encode_uvarint(&mut out, seq);
        wire::encode_uvarint(&mut out, nonce);
        wire::encode_uvarint(&mut out, port);
        out
    }

    /// Handle a signature response from a peer.
    /// `rtt` is measured by the peer tasks from SigReq flush to SigRes arrival.
    pub fn handle_response(&mut self, peer_id: PeerId, key: &PublicKey, res: &wire::SigRes, rtt: Duration) {
        let req_match = self
            .requests
            .get(key)
            .map_or(false, |r| r.seq == res.seq && r.nonce == res.nonce);

        // Go refreshes srrt on every verified SigRes, matching or not.
        if !rtt.is_zero() {
            self.rtts.insert(peer_id, rtt);
        }

        if !self.responses.contains_key(key) && req_match {
            tracing::debug!("SigRes accepted from {:?}, rtt={:?}", hex::encode(&key[..4]), rtt);
            self.res_seq_ctr += 1;
            self.res_seqs.insert(*key, self.res_seq_ctr);
            self.responses.insert(
                *key,
                SigResState {
                    seq: res.seq,
                    nonce: res.nonce,
                    port: res.port,
                    psig: res.psig,
                },
            );
        }

        if !self.responded.contains(&peer_id) && req_match {
            self.responded.insert(peer_id);
            let lag = self.lags.get(&peer_id).copied().unwrap_or(UNKNOWN_LATENCY);
            let new_lag = if lag == UNKNOWN_LATENCY {
                rtt * 2 // penalty for new links
            } else {
                let prev = lag;
                let mut l = lag * 7 / 8;
                l += rtt.min(prev * 2) / 8;
                l
            };
            self.lags.insert(peer_id, new_lag);
        }
    }

    // -----------------------------------------------------------------------
    // Tree update & fix
    // -----------------------------------------------------------------------

    /// Process a tree announcement. Returns true if accepted.
    pub fn update(&mut self, ann: &RouterAnnounce) -> bool {
        if let Some(info) = self.infos.get(&ann.key) {
            // CRDT ordering: same logic as Go — DO NOT CHANGE
            match () {
                _ if info.seq > ann.seq => {
                    tracing::debug!("Announce REJECTED (old seq): key={:02x?} old_seq={} new_seq={}", &ann.key[..8], info.seq, ann.seq);
                    return false;
                }
                _ if info.seq < ann.seq => {}
                _ if info.parent < ann.parent => {
                    tracing::debug!("Announce REJECTED (parent ordering): key={:02x?} old_parent={:02x?} new_parent={:02x?}", &ann.key[..4], &info.parent[..4], &ann.parent[..8]);
                    return false;
                }
                _ if ann.parent < info.parent => {}
                _ if ann.nonce < info.nonce => {}
                _ => {
                    tracing::debug!("Announce REJECTED (nonce/default): key={:02x?} old_nonce={} new_nonce={}", &ann.key[..8], info.nonce, ann.nonce);
                    return false;
                }
            }
        } else {
            tracing::debug!("Announce NEW node: key={:02x?} parent={:02x?} seq={}", &ann.key[..4], &ann.parent[..8], ann.seq);
        }

        // Clean up sent info
        for sent in self.sent.values_mut() {
            sent.remove(&ann.key);
        }
        self.reset_cache();

        // Save info
        let info = RouterInfo {
            parent: ann.parent,
            seq: ann.seq,
            nonce: ann.nonce,
            port: ann.port,
            psig: ann.psig,
            sig: ann.sig,
        };
        self.infos.insert(ann.key, info);
        self.info_times.insert(ann.key, Instant::now());

        true
    }

    /// Handle an announcement from a peer.
    pub fn handle_announce(&mut self,peer_id: PeerId, peer_key: &PublicKey, ann: &RouterAnnounce) -> Vec<RouterAction> {
        let mut actions = Vec::new();

        if self.update(ann) {
            tracing::debug!("Announce accepted: key={:?} parent={:?} seq={}", hex::encode(&ann.key[..8]), hex::encode(&ann.parent[..8]), ann.seq);
            if ann.key == self.crypto.public_key {
                tracing::debug!("Announce for self accepted, setting refresh=true (from peer {:?}, seq={})", hex::encode(&ann.parent[..8]), ann.seq);
                self.refresh = true;
            }
            if let Some(sent) = self.sent.get_mut(peer_key) {
                sent.insert(ann.key);
            }
        } else {
            // We didn't accept — send back what we know if it's different
            let info = RouterInfo {
                parent: ann.parent,
                seq: ann.seq,
                nonce: ann.nonce,
                port: ann.port,
                psig: ann.psig,
                sig: ann.sig,
            };
            if let Some(old_info) = self.infos.get(&ann.key) {
                if *old_info != info {
                    if let Some(sent) = self.sent.get_mut(peer_key) {
                        sent.insert(ann.key);
                    }
                    actions.push(RouterAction::SendAnnounce {
                        peer_id,
                        ann: old_info.get_announce(ann.key).to_wire(),
                    });
                } else {
                    if let Some(sent) = self.sent.get_mut(peer_key) {
                        sent.insert(ann.key);
                    }
                }
            }
        }

        actions
    }

    /// Become root: create self-signed announcement.
    fn become_root(&mut self) -> bool {
        let req = self.new_req();
        let self_key = self.crypto.public_key;

        // Sign as parent (self-rooted: node == parent)
        let res_bytes = Self::sig_res_bytes_for_sig(&self_key, &self_key, req.seq, req.nonce, 0);
        let psig = self.crypto.sign(&res_bytes);

        let ann = RouterAnnounce {
            key: self_key,
            parent: self_key,
            seq: req.seq,
            nonce: req.nonce,
            port: 0,
            psig,
            sig: psig, // self-signed: sig == psig
        };

        debug_assert!(ann.check());
        self.update(&ann)
    }

    /// Use a signature response to set a new parent.
    fn use_response(&mut self, peer_key: &PublicKey, res: &SigResState) -> bool {
        let self_key = self.crypto.public_key;
        let bs = Self::sig_res_bytes_for_sig(&self_key, peer_key, res.seq, res.nonce, res.port);
        let sig = self.crypto.sign(&bs);

        let ann = RouterAnnounce {
            key: self_key,
            parent: *peer_key,
            seq: res.seq,
            nonce: res.nonce,
            port: res.port,
            psig: res.psig,
            sig,
        };

        self.update(&ann)
    }

    /// Parent selection: returns the best root and the parent leading to it.
    fn select_parent(&self) -> (PublicKey, PublicKey) {
        let self_key = self.crypto.public_key;
        let mut best_root = self_key;
        let mut best_parent = self_key;
        let mut best_cost = u64::MAX;

        let self_info_parent = self.infos.get(&self_key).map(|i| i.parent).unwrap_or(self_key);

        // Check current parent
        if self.peers.contains_key(&self_info_parent) {
            let (root, dists, valid) = self.get_root_and_dists(&self_key);
            // Only retain the current path when it reaches a confirmed root.
            if valid && root < best_root {
                let mut cost = u64::MAX;
                if let Some(peers) = self.peers.get(&self_info_parent) {
                    for (_, entry) in peers {
                        let dist_to_root = dists.get(&root).copied().unwrap_or(u64::MAX);
                        let c = dist_to_root.saturating_mul(self.get_cost(entry.id));
                        if c < cost {
                            cost = c;
                        }
                    }
                }
                best_root = root;
                best_parent = self_info_parent;
                best_cost = cost;
            }
        }

        // Check all peers with responses
        let response_keys: Vec<PublicKey> = self.responses.keys().copied().collect();
        for pk in response_keys {
            if !self.infos.contains_key(&pk) {
                continue;
            }
            let (p_root, p_dists, valid) = self.get_root_and_dists(&pk);
            if !valid {
                // Incomplete or looping ancestry doesn't identify a root.
                continue;
            }
            if p_dists.contains_key(&self_key) {
                continue; // would loop
            }
            let mut cost = u64::MAX;
            if let Some(peers) = self.peers.get(&pk) {
                for (_, entry) in peers {
                    // +1 for the hop to the peer, otherwise a root peer always costs 0.
                    let dist_to_root = p_dists.get(&p_root).map_or(u64::MAX, |d| d + 1);
                    let c = dist_to_root.saturating_mul(self.get_cost(entry.id));
                    if c < cost {
                        cost = c;
                    }
                }
            }
            if p_root < best_root {
                best_root = p_root;
                best_parent = pk;
                best_cost = cost;
            } else if p_root != best_root {
                continue;
            }
            if (self.refresh && cost * 2 < best_cost)
                || (best_parent != self_info_parent && cost < best_cost)
            {
                best_root = p_root;
                best_parent = pk;
                best_cost = cost;
            }
        }

        (best_root, best_parent)
    }

    /// Parent selection: choose the best root and parent.
    fn fix(&mut self) -> Vec<RouterAction> {
        let self_key = self.crypto.public_key;
        let self_info_parent = self.infos.get(&self_key).map(|i| i.parent).unwrap_or(self_key);
        let (best_root, best_parent) = self.select_parent();

        let mut actions = Vec::new();

        // The same parent can assign us a different port after a reconnect. Without
        // this we kept advertising coordinates through the old port until the next
        // periodic refresh, and traffic sent to them could not reach us.
        let self_port = self.infos.get(&self_key).map(|i| i.port);
        let port_changed = self
            .responses
            .get(&best_parent)
            .map_or(false, |res| Some(res.port) != self_port);

        if self.refresh || self.do_root1 || self.do_root2 || self_info_parent != best_parent || port_changed {
            tracing::debug!(
                "fix: entering change block: refresh={} do_root1={} do_root2={} parent_changed={} port_changed={} best_parent={:?} best_root={:?}",
                self.refresh, self.do_root1, self.do_root2,
                self_info_parent != best_parent, port_changed,
                hex::encode(&best_parent[..8]), hex::encode(&best_root[..8]),
            );
            let res = self.responses.get(&best_parent).cloned();
            if let Some(res) = res {
                if best_root != self_key && self.use_response(&best_parent, &res) {
                    let (_, new_coords) = self.get_root_and_path(&self.crypto.public_key);
                    tracing::debug!("Tree: adopted parent {} root {} coords={:?}",
                        hex::encode(&best_parent[..8]), hex::encode(&best_root[..8]), new_coords);
                    self.refresh = false;
                    self.do_root1 = false;
                    self.do_root2 = false;
                    actions.extend(self.send_reqs());
                    return actions;
                }
                tracing::debug!("fix: use_response failed for {:?}", hex::encode(&best_parent[..8]));
            } else {
                tracing::debug!("fix: no response for best_parent {:?}", hex::encode(&best_parent[..8]));
            }

            if self.do_root2 {
                tracing::debug!("Tree: becoming root (self-rooted, no valid parent response)");
                self.become_root();
                self.refresh = false;
                self.do_root1 = false;
                self.do_root2 = false;
                actions.extend(self.send_reqs());
            } else if !self.do_root1 {
                tracing::debug!("fix: setting do_root1=true");
                self.do_root1 = true;
            }
        }

        actions
    }

    fn send_reqs(&mut self) -> Vec<RouterAction> {
        let mut actions = Vec::new();
        self.clear_reqs();
        let peer_keys: Vec<(PublicKey, Vec<PeerId>)> = self
            .peers
            .iter()
            .map(|(k, ps)| (*k, ps.keys().copied().collect()))
            .collect();

        for (pk, peer_ids) in peer_keys {
            let req = self.new_req();
            self.requests.insert(pk, req.clone());
            for peer_id in peer_ids {
                self.responded.remove(&peer_id);
                actions.push(RouterAction::SendSigReq {
                    peer_id,
                    req: wire::SigReq {
                        seq: req.seq,
                        nonce: req.nonce,
                    },
                });
            }
        }
        actions
    }

    fn clear_reqs(&mut self) {
        self.requests.clear();
        self.responses.clear();
        self.res_seqs.clear();
        self.res_seq_ctr = 0;
    }

    // -----------------------------------------------------------------------
    // Announcements
    // -----------------------------------------------------------------------

    fn send_announces(&mut self) -> Vec<RouterAction> {
        let mut actions = Vec::new();
        let self_key = self.crypto.public_key;
        let self_anc = self.get_ancestry(&self_key);

        let peer_keys: Vec<PublicKey> = self.sent.keys().copied().collect();
        for peer_key in peer_keys {
            let peer_anc = self.get_ancestry(&peer_key);

            let mut to_send = Vec::new();
            let sent = self.sent.get_mut(&peer_key).unwrap();

            for k in &self_anc {
                if !sent.contains(k) {
                    to_send.push(*k);
                    sent.insert(*k);
                }
            }
            for k in &peer_anc {
                if !sent.contains(k) {
                    to_send.push(*k);
                    sent.insert(*k);
                }
            }

            // Prepare announcements
            let anns: Vec<wire::Announce> = to_send
                .iter()
                .filter_map(|k| self.infos.get(k).map(|info| info.get_announce(*k).to_wire()))
                .collect();

            // Send to all peer connections
            if let Some(peers) = self.peers.get(&peer_key) {
                for (_, entry) in peers {
                    for ann in &anns {
                        tracing::debug!(
                            "Sending announce to peer {:?}: key={:?} parent={:?} seq={}",
                            hex::encode(&peer_key[..4]),
                            hex::encode(&ann.key[..4]),
                            hex::encode(&ann.parent[..4]),
                            ann.sig_res.seq
                        );
                        actions.push(RouterAction::SendAnnounce {
                            peer_id: entry.id,
                            ann: ann.clone(),
                        });
                    }
                }
            }
        }

        actions
    }

    // -----------------------------------------------------------------------
    // Tree traversal
    // -----------------------------------------------------------------------

    /// Get root and each known ancestor's distance from `dest`. The result is
    /// only valid (third element) if the ancestry terminates at a node that
    /// identifies itself as root; loops and missing ancestors make it invalid.
    pub fn get_root_and_dists(&self, dest: &PublicKey) -> (PublicKey, HashMap<PublicKey, u64>, bool) {
        let mut dists = HashMap::default();
        let mut next = *dest;
        let mut dist = 0u64;

        loop {
            if dists.contains_key(&next) {
                return ([0u8; 32], dists, false);
            }
            let Some(info) = self.infos.get(&next) else {
                return ([0u8; 32], dists, false);
            };
            dists.insert(next, dist);
            if info.parent == next {
                return (next, dists, true);
            }
            dist += 1;
            next = info.parent;
        }
    }

    /// Get root and path (coordinates) from root to destination.
    pub fn get_root_and_path(&self, dest: &PublicKey) -> (PublicKey, Vec<PeerPort>) {
        let mut ports = Vec::new();
        let mut visited = HashSet::default();
        let mut root;
        let mut next = *dest;

        loop {
            if visited.contains(&next) {
                return (*dest, Vec::new()); // loop detected
            }
            if let Some(info) = self.infos.get(&next) {
                root = next;
                visited.insert(next);
                if next == info.parent {
                    break; // reached root
                }
                ports.push(info.port);
                next = info.parent;
            } else {
                return (*dest, Vec::new()); // dead end
            }
        }

        ports.reverse();
        (root, ports)
    }

    /// Get cached root and coordinates for a key. Computes and caches if not present.
    fn cached_root_and_path(&mut self, key: &PublicKey) -> &RouterPath {
        if !self.cache.contains_key(key) {
            let (root, path) = self.get_root_and_path(key);
            self.cache.insert(*key, RouterPath { root, path });
        }
        &self.cache[key]
    }

    /// Get cached coordinates for a key. Computes and caches if not present.
    fn cached_coords(&mut self, key: &PublicKey) -> Vec<PeerPort> {
        self.cached_root_and_path(key).path.clone()
    }

    /// Get distance between a path and a key in tree-space.
    fn get_dist(&mut self, dest_path: &[PeerPort], key: &PublicKey) -> u64 {
        let self_key = self.crypto.public_key;
        let self_root = self.cached_root_and_path(&self_key).root;
        let root = self.cached_root_and_path(key).root;
        if self.infos.get(&root).map_or(true, |info| info.parent != root) {
            // A failed ancestry walk is not the empty path of a real root.
            return u64::MAX;
        }
        if root != self_root {
            // Coordinates from different roots are not comparable.
            return u64::MAX;
        }
        let key_path = &self.cache[key].path;

        let end = dest_path.len().min(key_path.len());
        let mut dist = (key_path.len() + dest_path.len()) as u64;
        for idx in 0..end {
            if key_path[idx] == dest_path[idx] {
                dist -= 2;
            } else {
                break;
            }
        }
        dist
    }

    pub(crate) fn get_cost(&self, peer_id: PeerId) -> u64 {
        let lag = self.lags.get(&peer_id).copied().unwrap_or(UNKNOWN_LATENCY);
        let c = lag.as_millis() as u64;
        if c == 0 { 1 } else { c }
    }

    /// Greedy routing lookup: find the best next-hop peer.
    pub fn lookup(&mut self, path: &[PeerPort], watermark: &mut u64) -> Option<PeerId> {
        let self_key = self.crypto.public_key;
        let self_dist = self.get_dist(path, &self_key);
        if self_dist >= *watermark {
            tracing::debug!("Lookup path {:?} - self too far (dist={} >= watermark={})", path, self_dist, watermark);
            return None;
        }
        let mut best_dist = self_dist;
        *watermark = self_dist;

        tracing::debug!("Lookup path {:?} - self_dist={}", path, self_dist);

        // Collect candidates: peers closer than us
        let mut candidates: Vec<PeerEntry> = Vec::new();
        let peer_keys: Vec<PublicKey> = self.peers.keys().copied().collect();
        for k in &peer_keys {
            let dist = self.get_dist(path, k);
            tracing::trace!("  Peer {:02x?} dist={} (closer={}) best_dist={}", hex::encode(&k[..8]), dist, dist < best_dist, best_dist);
            if dist < best_dist {
                if let Some(peers) = self.peers.get(k) {
                    // Drop a peer's lower-preference links before comparing costs.
                    // Comparing priorities pairwise in the loop below only worked when
                    // two links of one peer were adjacent, so depending on map order a
                    // cheap backup link could beat a third peer and get picked.
                    let prio = peers.values().map(|e| e.prio).min();
                    candidates.extend(peers.values().filter(|e| Some(e.prio) == prio).cloned());
                }
            }
        }

        // Find best candidate
        let mut best_peer: Option<PeerEntry> = None;
        let mut best_cost = u64::MAX;
        best_dist = u64::MAX;

        for p in &candidates {
            let dist = self.get_dist(path, &p.key);
            let cost = self.get_cost(p.id);

            let accept = |bp: &mut Option<PeerEntry>, bc: &mut u64, bd: &mut u64| {
                *bp = Some(p.clone());
                *bc = cost;
                *bd = dist;
            };

            match best_peer {
                None => accept(&mut best_peer, &mut best_cost, &mut best_dist),
                Some(ref bp) => {
                    if cost.saturating_mul(dist) < best_cost.saturating_mul(best_dist) {
                        accept(&mut best_peer, &mut best_cost, &mut best_dist);
                    } else if cost.saturating_mul(dist) > best_cost.saturating_mul(best_dist) {
                        continue;
                    } else if dist < best_dist {
                        accept(&mut best_peer, &mut best_cost, &mut best_dist);
                    } else if dist > best_dist {
                        continue;
                    } else if cost < best_cost {
                        accept(&mut best_peer, &mut best_cost, &mut best_dist);
                    } else if cost > best_cost {
                        continue;
                    } else if p.order < bp.order {
                        accept(&mut best_peer, &mut best_cost, &mut best_dist);
                    }
                }
            }
        }

        best_peer.map(|p| p.id)
    }

    // -----------------------------------------------------------------------
    // Ancestry
    // -----------------------------------------------------------------------

    fn get_ancestry(&self, key: &PublicKey) -> Vec<PublicKey> {
        let mut anc = self.backwards_ancestry(key);
        anc.reverse();
        anc
    }

    fn backwards_ancestry(&self, key: &PublicKey) -> Vec<PublicKey> {
        let mut anc = Vec::new();
        let mut here = *key;
        loop {
            if anc.contains(&here) {
                return anc;
            }
            if let Some(info) = self.infos.get(&here) {
                anc.push(here);
                here = info.parent;
            } else {
                return anc;
            }
        }
    }

    // -----------------------------------------------------------------------
    // Traffic handling
    // -----------------------------------------------------------------------

    /// Handle outbound traffic (from local application).
    pub fn send_traffic(&mut self, mut tr: crate::traffic::TrafficPacket) -> Vec<RouterAction> {
        // Direct-peer shortcut: when the destination is a node we already have a
        // link to, hand the packet straight to that link instead of discovering a
        // path for it first. Saves a full lookup round trip on the first packet.
        //
        // `watermark = 0` is what makes this safe: the receiver's `lookup()` bails
        // out at `self_dist >= watermark` (nothing can be strictly closer than 0),
        // returns no next hop, and falls through to the local-delivery branch — so
        // the packet is delivered regardless of what `path` says, and can never be
        // forwarded onwards from there. Go's `_lookup` has the same rule, so this
        // stays wire-compatible with Go peers.
        //
        // Empty payloads are excluded on purpose: `send_lookup` is implemented as
        // an empty traffic packet whose only job is to fall into the lookup branch
        // below. Delivering it to the peer instead would be a no-op (too short to
        // parse as a session message) and the lookup would never go out.
        if !tr.payload.is_empty() {
            if let Some(peer_id) = self.best_peer_for_key(&tr.dest) {
                let self_key = self.crypto.public_key;
                tr.path = self.cached_coords(&tr.dest);
                tr.from = self.cached_coords(&self_key);
                tr.watermark = 0;
                tracing::debug!(
                    "Direct peer shortcut for {}, sending to peer {}",
                    hex::encode(&tr.dest[..8]),
                    peer_id
                );
                return vec![RouterAction::SendTraffic {
                    peer_id,
                    traffic: tr,
                }];
            }
        }

        // Use pathfinder to find path
        if let Some(path) = self.pathfinder.get_path(&tr.dest) {
            tr.path = path.to_vec();
            let self_key = self.crypto.public_key;
            tr.from = self.cached_coords(&self_key);

            // Only cache when the slot is empty (consumed by a path-notify).
            // For a steady-state stream the path is stable so this runs at most
            // once per path-notify event rather than once per packet.
            if self.pathfinder.needs_traffic_cache(&tr.dest) {
                let cached = tr.clone();
                self.pathfinder.cache_traffic(&tr.dest, cached);
            }

            return self.route_traffic(tr);
        }

        // No path — initiate lookup
        tracing::debug!("No path to {:?}, initiating lookup", hex::encode(&tr.dest[..8]));
        let dest = tr.dest;
        let xform = self.blooms.x_key(&dest, &self.bloom_transform);
        self.pathfinder.ensure_rumor(xform);
        self.pathfinder.cache_rumor_traffic(&xform, tr);

        if !self.pathfinder.should_throttle_rumor(&xform, self.path_throttle) {
            self.pathfinder.mark_rumor_sent(&xform);
            return self.do_send_lookup(&dest);
        }

        Vec::new()
    }

    /// Route traffic to next hop or deliver locally.
    pub fn route_traffic(&mut self, tr: crate::traffic::TrafficPacket) -> Vec<RouterAction> {
        let mut watermark = tr.watermark;
        let path = tr.path.clone();

        tracing::debug!("Route traffic {:?}, for: {}", path, hex::encode(&tr.dest[..8]));
        // The destination key decides, not the coordinates: they go stale when the tree
        // changes, and looking them up first sent packets that had already reached us
        // back out to another peer.
        if tr.dest == self.crypto.public_key {
            tracing::debug!("Traffic arrived for us: {} bytes from {:?}", tr.payload.len(), hex::encode(&tr.source[..4]));
            // Adopt a path back to the source from its coords in the packet, so a
            // reply needs no lookup of its own (see learn_path_from_traffic).
            self.pathfinder.learn_path_from_traffic(&tr.source, &tr.from);
            self.pathfinder.reset_timeout(&tr.source);
            vec![RouterAction::DeliverTraffic { traffic: tr }]
        } else if let Some(peer_id) = self.lookup(&path, &mut watermark) {
            tracing::debug!("Routing traffic for other peer {peer_id}");
            let mut tr = tr;
            tr.watermark = watermark;
            vec![RouterAction::SendTraffic {
                peer_id,
                traffic: tr,
            }]
        } else {
            tracing::debug!("Broken path for traffic");
            // Path broken
            self.do_broken(&tr)
        }
    }

    /// Handle incoming traffic from a peer.
    pub fn handle_traffic(&mut self, tr: crate::traffic::TrafficPacket) -> Vec<RouterAction> {
        self.route_traffic(tr)
    }

    // -----------------------------------------------------------------------
    // Path discovery (delegating to pathfinder)
    // -----------------------------------------------------------------------

    fn do_send_lookup(&mut self, dest: &PublicKey) -> Vec<RouterAction> {
        if self.pathfinder.should_throttle_lookup(dest, self.path_throttle) {
            tracing::debug!("Lookup throttled for {:?}", hex::encode(&dest[..8]));
            return Vec::new();
        }
        self.pathfinder.mark_lookup_sent(dest);

        let self_key = self.crypto.public_key;
        let from = self.cached_coords(&self_key);

        let lookup = wire::PathLookup {
            source: self_key,
            dest: *dest,
            from: from.clone(),
        };

        let actions = self.handle_lookup_internal(&self_key, &lookup);
        let n_sent = actions.iter().filter(|a| matches!(a, RouterAction::SendPathLookup { .. })).count();
        tracing::debug!("PathLookup SENT dest={} coords={:?} targets={}", hex::encode(dest), from, n_sent);
        actions
    }

    /// Force a path lookup for the given destination, bypassing the rumor throttle.
    pub fn force_lookup(&mut self, dest: PublicKey) -> Vec<RouterAction> {
        let xform = self.blooms.x_key(&dest, &self.bloom_transform);
        // Reset rumor send_time so throttle doesn't suppress the send
        if let Some(rumor) = self.pathfinder.rumors.get_mut(&xform) {
            rumor.send_time = None;
        } else {
            self.pathfinder.ensure_rumor(xform);
        }
        self.do_send_lookup(&dest)
    }

    fn handle_lookup_internal(&mut self,from_key: &PublicKey, lookup: &wire::PathLookup) -> Vec<RouterAction> {
        let mut actions = Vec::new();

        // Multicast to matching peers
        let targets = self.blooms.get_multicast_targets(from_key, &lookup.dest, &self.bloom_transform);
        tracing::debug!("Lookup multicast to {} targets", targets.len());
        for target_key in targets {
            if let Some(peer_id) = self.best_peer_for_key(&target_key) {
                actions.push(RouterAction::SendPathLookup {
                    peer_id,
                    lookup: lookup.clone(),
                });
            }
        }

        // Check if we match the destination
        let dx = self.blooms.x_key(&lookup.dest, &self.bloom_transform);
        let sx = self
            .blooms
            .x_key(&self.crypto.public_key, &self.bloom_transform);
        tracing::debug!("Lookup self-check: dx={:?} sx={:?} match={}", hex::encode(&dx[..8]), hex::encode(&sx[..8]), dx == sx);
        if dx == sx {
            let self_key = self.crypto.public_key;
            let path = self.cached_coords(&self_key);

            let mut notify_info = crate::pathfinder::OwnPathInfo {
                seq: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
                path,
                sig: [0u8; 64],
            };

            if !self.pathfinder.info.content_equal(&notify_info) {
                notify_info.sign(&self.crypto);
                self.pathfinder.info = notify_info.clone();
            } else {
                notify_info = self.pathfinder.info.clone();
            }

            let notify = wire::PathNotify {
                path: lookup.from.clone(),
                watermark: u64::MAX,
                source: self_key,
                dest: lookup.source,
                info: wire::PathNotifyInfo {
                    seq: notify_info.seq,
                    path: notify_info.path,
                    sig: notify_info.sig,
                },
            };

            actions.extend(self.handle_notify_internal(&self_key, &notify));
        }

        actions
    }

    /// Handle incoming lookup from a peer.
    pub fn handle_lookup(&mut self, peer_key: &PublicKey, lookup: &wire::PathLookup) -> Vec<RouterAction> {
        tracing::debug!("Received lookup from {:?} for dest {:?} (source={:?})",
            hex::encode(&peer_key[..8]), hex::encode(&lookup.dest[..8]), hex::encode(&lookup.source[..8]));
        if !self.blooms.is_on_tree(peer_key) {
            tracing::debug!("Dropping lookup from {:?}: peer not on tree", hex::encode(&peer_key[..8]));
            return Vec::new();
        }
        self.handle_lookup_internal(peer_key, lookup)
    }

    fn handle_notify_internal(&mut self,_from_key: &PublicKey, notify: &wire::PathNotify) -> Vec<RouterAction> {
        let mut actions = Vec::new();
        tracing::debug!("PathNotify: src={} dest={} path_len={}", hex::encode(&notify.source[..8]), hex::encode(&notify.dest[..8]), notify.path.len());

        // Forward only what isn't for us: with stale coordinates a lookup would send
        // our own notify away again (see route_traffic).
        if notify.dest != self.crypto.public_key {
            let mut watermark = notify.watermark;
            if let Some(peer_id) = self.lookup(&notify.path, &mut watermark) {
                tracing::debug!("PathNotify FWD src={} dest={} to peer={}", hex::encode(&notify.source[..8]), hex::encode(&notify.dest[..8]), peer_id);
                let mut fwd = notify.clone();
                fwd.watermark = watermark;
                actions.push(RouterAction::SendPathNotify {
                    peer_id,
                    notify: fwd,
                });
            } else {
                tracing::debug!("PathNotify not for us (dest={}), discarding", hex::encode(&notify.dest[..8]));
            }
            return actions;
        }
        tracing::debug!("PathNotify RECEIVED from source={} path={:?}", hex::encode(&notify.source[..8]), notify.info.path);

        // Verify signature
        let info_bytes = {
            let mut out = Vec::new();
            wire::encode_uvarint(&mut out, notify.info.seq);
            wire::encode_path(&mut out, &notify.info.path);
            out
        };
        if !Crypto::verify(&notify.source, &info_bytes, &notify.info.sig) {
            tracing::warn!("PathNotify signature verification failed for source {:?}", hex::encode(&notify.source[..4]));
            return actions;
        }

        let xformed_source = self.blooms.x_key(&notify.source, &self.bloom_transform);

        let (accepted, traffic) = self.pathfinder.accept_notify(
            notify.source,
            xformed_source,
            notify.info.seq,
            notify.info.path.clone(),
            self.path_timeout,
        );

        if let Some(mut traffic) = traffic {
            // Update path and from before routing (Go: _handleTraffic does tr.path = info.path).
            // The cached traffic may have a stale or empty path (e.g. was buffered before any
            // path was known).  We must set the correct path NOW or route_traffic will call
            // do_broken immediately, marking the freshly-stored path as broken again.
            traffic.path = notify.info.path.clone();
            let self_key = self.crypto.public_key;
            traffic.from = self.cached_coords(&self_key);
            actions.extend(self.route_traffic(traffic));
        }

        // Only notify the upper layer when the path was actually updated (matches Go).
        if accepted {
            actions.push(RouterAction::PathNotifyCallback { key: notify.source });
        }

        actions
    }

    /// Handle incoming path notify from a peer.
    pub fn handle_notify(&mut self,peer_key: &PublicKey, notify: &wire::PathNotify) -> Vec<RouterAction> {
        self.handle_notify_internal(peer_key, notify)
    }

    fn do_broken(&mut self, tr: &crate::traffic::TrafficPacket) -> Vec<RouterAction> {
        tracing::debug!("route_traffic: no next-hop for path={:?} to {}, marking broken",
            tr.path, hex::encode(&tr.dest[..8]));
        let broken = wire::PathBroken {
            path: tr.from.clone(),
            watermark: u64::MAX,
            source: tr.source,
            dest: tr.dest,
        };
        self.handle_broken_internal(&broken)
    }

    fn handle_broken_internal(&mut self, broken: &wire::PathBroken) -> Vec<RouterAction> {
        let mut actions = Vec::new();

        // A broken path is reported back to the original traffic source, so forward
        // only if that isn't us, whatever the coordinates say (see route_traffic).
        if broken.source != self.crypto.public_key {
            let mut watermark = broken.watermark;
            if let Some(peer_id) = self.lookup(&broken.path, &mut watermark) {
                tracing::debug!("PathBroken: forwarding source={} dest={} to peer {}",
                    hex::encode(&broken.source[..8]), hex::encode(&broken.dest[..8]), peer_id);
                let mut fwd = broken.clone();
                fwd.watermark = watermark;
                actions.push(RouterAction::SendPathBroken { peer_id, broken: fwd, });
            } else {
                tracing::debug!("PathBroken: discarding (not for us) source={} dest={} path={:?}",
                    hex::encode(&broken.source[..8]), hex::encode(&broken.dest[..8]), broken.path);
            }
            return actions;
        }

        // PathBroken is for us: mark the path broken and re-initiate lookup.
        tracing::debug!("PathBroken: our path to {} is broken, re-looking up",
            hex::encode(&broken.dest[..8]));

        self.pathfinder.handle_broken(&broken.dest);
        if !self.pathfinder.should_throttle_lookup(&broken.dest, self.path_throttle) {
            actions.extend(self.do_send_lookup(&broken.dest));
        }

        actions
    }

    /// Handle incoming path broken from a peer.
    pub fn handle_broken(&mut self, broken: &wire::PathBroken) -> Vec<RouterAction> {
        tracing::debug!("PathBroken received: source={} dest={} path={:?}",
            hex::encode(&broken.source[..8]), hex::encode(&broken.dest[..8]), broken.path);
        self.handle_broken_internal(broken)
    }

    // -----------------------------------------------------------------------
    // Helper: best peer for a key
    // -----------------------------------------------------------------------

    fn best_peer_for_key(&self, key: &PublicKey) -> Option<PeerId> {
        self.peers.get(key).and_then(|peers| {
            peers
                .values()
                .min_by_key(|e| e.prio)
                .map(|e| e.id)
        })
    }

    /// Force an immediate router refresh on the next maintenance tick.
    /// Called after the runtime detects a wall-clock jump (Android Doze
    /// resume): the rest of the mesh has likely expired our tree info on
    /// their side, so we need to re-announce now rather than waiting up to
    /// `router_refresh` (4 min) for the periodic timer.
    pub fn force_refresh(&mut self) {
        self.refresh = true;
        self.do_root1 = true;
        self.do_root2 = true;
        // Backdate last_refresh so the next do_maintenance() also schedules
        // the SigReq cycle even if force_refresh() is called repeatedly.
        self.last_refresh = Instant::now()
            .checked_sub(self.router_refresh)
            .unwrap_or_else(Instant::now);
    }

    /// Expire old router infos.
    pub fn expire_infos(&mut self) {
        let now = Instant::now();
        let self_key = self.crypto.public_key;
        let timeout = self.router_timeout;
        let refresh = self.router_refresh;

        let expired: Vec<PublicKey> = self
            .info_times
            .iter()
            .filter(|(k, t)| {
                if **k == self_key {
                    now.duration_since(**t) >= refresh
                } else {
                    now.duration_since(**t) >= timeout
                }
            })
            .map(|(k, _)| *k)
            .collect();

        let mut removed = 0usize;
        for key in expired {
            if key == self_key {
                tracing::debug!("expire_infos: self info aged out, triggering refresh (router_refresh={}s)",
                    self.router_refresh.as_secs());
                self.refresh = true;
            } else {
                tracing::debug!("expire_infos: evicting node {} (last seen {}s ago)",
                    hex::encode(&key[..8]),
                    self.info_times.get(&key).map_or(0, |t| now.duration_since(*t).as_secs()));
                self.infos.remove(&key);
                self.info_times.remove(&key);
                for sent in self.sent.values_mut() {
                    sent.remove(&key);
                }
                self.reset_cache();
                removed += 1;
            }
        }
        if removed > 0 {
            tracing::debug!("expire_infos: evicted {} nodes, tree now has {} entries (timeout={}s)",
                removed, self.infos.len(), self.router_timeout.as_secs());
        }
    }

    /// Handle incoming bloom filter from a peer.
    pub fn handle_bloom(&mut self,peer_key: &PublicKey, filter: crate::bloom::BloomFilter) {
        self.blooms.handle_bloom(peer_key, filter);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    fn make_router() -> Router {
        let key = SigningKey::generate(&mut OsRng);
        let crypto = Crypto::new(key);
        let config = crate::config::Config::default();
        Router::new(crypto, &config)
    }

    #[test]
    fn become_root_on_first_maintenance() {
        let mut router = make_router();
        let self_key = router.crypto.public_key;

        let _actions = router.do_maintenance();

        // After maintenance with do_root2=true, we should have our own info
        assert!(router.infos.contains_key(&self_key));
        let info = &router.infos[&self_key];
        assert_eq!(info.parent, self_key); // self-rooted
    }

    #[test]
    fn update_accepts_newer_seq() {
        let mut router = make_router();
        router.become_root();

        // Create a new announcement with higher seq
        let key2 = SigningKey::generate(&mut OsRng);
        let crypto2 = Crypto::new(key2);
        let ann = RouterAnnounce {
            key: crypto2.public_key,
            parent: crypto2.public_key,
            seq: 1,
            nonce: 42,
            port: 0,
            psig: crypto2.sign(&{
                let mut out = Vec::new();
                out.extend_from_slice(&crypto2.public_key);
                out.extend_from_slice(&crypto2.public_key);
                wire::encode_uvarint(&mut out, 1);
                wire::encode_uvarint(&mut out, 42);
                wire::encode_uvarint(&mut out, 0);
                out
            }),
            sig: [0u8; 64], // will be set properly
        };
        // Self-sign
        let bs = ann.bytes_for_sig();
        let mut ann = ann;
        ann.sig = crypto2.sign(&bs);

        assert!(ann.check());
        assert!(router.update(&ann));
        assert!(router.infos.contains_key(&crypto2.public_key));
    }

    /// Add a peer with the given key and return its PeerId.
    fn add_test_peer(router: &mut Router, key: PublicKey, id: PeerId) -> PeerId {
        router.add_peer(PeerEntry {
            id,
            key,
            port: id as PeerPort,
            prio: 0,
            order: id,
        });
        id
    }

    #[test]
    fn direct_peer_shortcut_bypasses_lookup() {
        let mut router = make_router();
        router.become_root();
        let self_key = router.crypto.public_key;
        let peer_key = Crypto::new(SigningKey::generate(&mut OsRng)).public_key;
        let peer_id = add_test_peer(&mut router, peer_key, 7);

        let tr = crate::traffic::TrafficPacket::new(self_key, peer_key, vec![1, 2, 3]);
        let actions = router.send_traffic(tr);

        // Straight to the link, no lookup at all.
        assert_eq!(actions.len(), 1);
        match &actions[0] {
            RouterAction::SendTraffic { peer_id: id, traffic } => {
                assert_eq!(*id, peer_id);
                // watermark 0 makes the receiver deliver locally instead of
                // forwarding, whatever the path says.
                assert_eq!(traffic.watermark, 0);
                assert_eq!(traffic.payload, vec![1, 2, 3]);
            }
            other => panic!("expected SendTraffic, got {:?}", other),
        }
    }

    #[test]
    fn direct_peer_shortcut_skips_empty_payload() {
        let mut router = make_router();
        router.become_root();
        let self_key = router.crypto.public_key;
        let peer_key = Crypto::new(SigningKey::generate(&mut OsRng)).public_key;
        add_test_peer(&mut router, peer_key, 7);

        // An empty payload is send_lookup's trigger packet: it must fall through
        // to the lookup branch, never get delivered to the peer as traffic.
        let tr = crate::traffic::TrafficPacket::new(self_key, peer_key, Vec::new());
        let actions = router.send_traffic(tr);

        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, RouterAction::SendTraffic { .. })),
            "empty-payload packet must not take the direct-peer shortcut"
        );
    }

    #[test]
    fn non_peer_destination_still_looks_up() {
        let mut router = make_router();
        router.become_root();
        let self_key = router.crypto.public_key;
        let peer_key = Crypto::new(SigningKey::generate(&mut OsRng)).public_key;
        let stranger = Crypto::new(SigningKey::generate(&mut OsRng)).public_key;
        add_test_peer(&mut router, peer_key, 7);

        let tr = crate::traffic::TrafficPacket::new(self_key, stranger, vec![1, 2, 3]);
        let actions = router.send_traffic(tr);

        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, RouterAction::SendTraffic { .. })),
            "traffic to a non-peer must go through path discovery"
        );
    }

    #[test]
    fn get_root_and_path_self_root() {
        let mut router = make_router();
        router.become_root();
        let self_key = router.crypto.public_key;

        let (root, path) = router.get_root_and_path(&self_key);
        assert_eq!(root, self_key);
        assert!(path.is_empty()); // root has empty path
    }

    /// Generate `n` signing keys sorted by public key (ascending), so tests
    /// can control which node wins the "lowest key is root" comparison.
    fn sorted_keys(n: usize) -> Vec<SigningKey> {
        let mut keys: Vec<SigningKey> = (0..n).map(|_| SigningKey::generate(&mut OsRng)).collect();
        keys.sort_by_key(|k| k.verifying_key().to_bytes());
        keys
    }

    fn pub_key(k: &SigningKey) -> PublicKey {
        k.verifying_key().to_bytes()
    }

    /// Insert a tree info without signatures; select_parent never checks them.
    fn set_info(router: &mut Router, key: PublicKey, parent: PublicKey) {
        router.infos.insert(
            key,
            RouterInfo { parent, seq: 1, nonce: 0, port: 0, psig: [0u8; 64], sig: [0u8; 64] },
        );
    }

    /// Make `key` a directly connected peer with the given link latency and a
    /// pending response, i.e. a parent candidate for select_parent.
    fn set_candidate(router: &mut Router, key: PublicKey, id: PeerId, lag_ms: u64) {
        let entry = PeerEntry { id, key, port: id as PeerPort, prio: 0, order: id };
        router.peers.entry(key).or_default().insert(id, entry);
        router.lags.insert(id, Duration::from_millis(lag_ms));
        router
            .responses
            .insert(key, SigResState { seq: 1, nonce: 0, port: 0, psig: [0u8; 64] });
    }

    #[test]
    fn root_and_dists_valid_chain() {
        let router = &mut make_router();
        let keys = sorted_keys(2);
        let (root, child) = (pub_key(&keys[0]), pub_key(&keys[1]));
        set_info(router, root, root);
        set_info(router, child, root);

        let (r, dists, valid) = router.get_root_and_dists(&child);
        assert!(valid);
        assert_eq!(r, root);
        assert_eq!(dists[&child], 0);
        assert_eq!(dists[&root], 1);
    }

    #[test]
    fn root_and_dists_rejects_missing_ancestor_and_loop() {
        let router = &mut make_router();
        let keys = sorted_keys(3);
        let (a, b, missing) = (pub_key(&keys[0]), pub_key(&keys[1]), pub_key(&keys[2]));

        set_info(router, a, missing);
        assert!(!router.get_root_and_dists(&a).2, "missing ancestor must be invalid");

        set_info(router, a, b);
        set_info(router, b, a);
        assert!(!router.get_root_and_dists(&a).2, "loop must be invalid");
    }

    #[test]
    fn select_parent_skips_incomplete_ancestry() {
        // `bogus` has the lowest key but its parent is unknown, so it must not
        // be mistaken for a root; the valid tree rooted at `root` wins.
        let keys = sorted_keys(5);
        let (bogus, root, mid, unknown) =
            (pub_key(&keys[0]), pub_key(&keys[1]), pub_key(&keys[2]), pub_key(&keys[3]));
        let mut router = Router::new(Crypto::new(keys[4].clone()), &crate::config::Config::default());

        set_info(&mut router, bogus, unknown);
        set_candidate(&mut router, bogus, 1, 10);
        set_info(&mut router, root, root);
        set_info(&mut router, mid, root);
        set_candidate(&mut router, mid, 2, 10);

        assert_eq!(router.select_parent(), (root, mid));
    }

    #[test]
    fn select_parent_drops_current_parent_with_incomplete_ancestry() {
        let keys = sorted_keys(3);
        let (parent, unknown) = (pub_key(&keys[0]), pub_key(&keys[1]));
        let mut router = Router::new(Crypto::new(keys[2].clone()), &crate::config::Config::default());
        let self_key = router.crypto.public_key;

        set_info(&mut router, self_key, parent);
        set_info(&mut router, parent, unknown);
        router.peers.entry(parent).or_default().insert(
            1,
            PeerEntry { id: 1, key: parent, port: 1, prio: 0, order: 1 },
        );

        assert_eq!(router.select_parent(), (self_key, self_key));
    }

    #[test]
    fn select_parent_counts_hop_to_root_peer() {
        // Slow direct link to the root (100ms, 1 hop) vs. fast link to the
        // root's child (1ms, 2 hops): the child is cheaper. Without the local
        // hop the root peer's cost was 0 and it always won.
        let keys = sorted_keys(3);
        let (root, child) = (pub_key(&keys[0]), pub_key(&keys[1]));
        let mut router = Router::new(Crypto::new(keys[2].clone()), &crate::config::Config::default());

        set_info(&mut router, root, root);
        set_candidate(&mut router, root, 1, 100);
        set_info(&mut router, child, root);
        set_candidate(&mut router, child, 2, 1);

        assert_eq!(router.select_parent(), (root, child));
    }

    #[test]
    fn get_dist_same_path() {
        let mut router = make_router();
        router.become_root();
        let self_key = router.crypto.public_key;

        let dist = router.get_dist(&[], &self_key);
        assert_eq!(dist, 0); // same node, same (empty) path
    }

    #[test]
    fn get_dist_same_root_child() {
        let mut router = make_router();
        router.become_root();
        let self_key = router.crypto.public_key;
        let child = Crypto::new(SigningKey::generate(&mut OsRng)).public_key;
        set_info(&mut router, child, self_key);
        router.infos.get_mut(&child).unwrap().port = 3;

        assert_eq!(router.get_dist(&[3], &child), 0);
        assert_eq!(router.get_dist(&[], &child), 1);
    }

    #[test]
    fn get_dist_ignores_dead_end_ancestry() {
        let mut router = make_router();
        router.become_root();
        let orphan = Crypto::new(SigningKey::generate(&mut OsRng)).public_key;
        let missing = Crypto::new(SigningKey::generate(&mut OsRng)).public_key;
        set_info(&mut router, orphan, missing);

        // The failed walk yields an empty path; it must not look like distance 0.
        assert_eq!(router.get_dist(&[], &orphan), u64::MAX);
        // Unknown node: no info at all.
        assert_eq!(router.get_dist(&[], &missing), u64::MAX);
    }

    #[test]
    fn get_dist_ignores_looping_ancestry() {
        let mut router = make_router();
        router.become_root();
        let a = Crypto::new(SigningKey::generate(&mut OsRng)).public_key;
        let b = Crypto::new(SigningKey::generate(&mut OsRng)).public_key;
        set_info(&mut router, a, b);
        set_info(&mut router, b, a);

        assert_eq!(router.get_dist(&[], &a), u64::MAX);
    }

    #[test]
    fn get_dist_ignores_different_root() {
        let mut router = make_router();
        router.become_root();
        let other_root = Crypto::new(SigningKey::generate(&mut OsRng)).public_key;
        let other_child = Crypto::new(SigningKey::generate(&mut OsRng)).public_key;
        set_info(&mut router, other_root, other_root);
        set_info(&mut router, other_child, other_root);

        assert_eq!(router.get_dist(&[], &other_root), u64::MAX);
        assert_eq!(router.get_dist(&[], &other_child), u64::MAX);
    }

    /// Coordinates that belong to nobody: closest to the root, so a lookup from
    /// `stale_coords_router` always finds a next hop for them.
    const STALE_COORDS: [PeerPort; 1] = [9];

    fn set_info_with_port(router: &mut Router, key: PublicKey, parent: PublicKey, port: PeerPort) {
        set_info(router, key, parent);
        router.infos.get_mut(&key).unwrap().port = port;
    }

    fn add_link(router: &mut Router, key: PublicKey, id: PeerId, prio: u8, lag_ms: u64) {
        let entry = PeerEntry { id, key, port: 1, prio, order: id };
        router.peers.entry(key).or_default().insert(id, entry);
        router.lags.insert(id, Duration::from_millis(lag_ms));
    }

    /// A router at [1, 2] below `parent` at [1] and `root` at [], linked to the root.
    /// Returns (router, root, parent).
    fn stale_coords_router() -> (Router, PublicKey, PublicKey) {
        let keys = sorted_keys(3);
        let (root, parent, me) = (pub_key(&keys[0]), pub_key(&keys[1]), pub_key(&keys[2]));
        let mut router = Router::new(Crypto::new(keys[2].clone()), &crate::config::Config::default());
        set_info_with_port(&mut router, root, root, 0);
        set_info_with_port(&mut router, parent, root, 1);
        set_info_with_port(&mut router, me, parent, 2);
        router.reset_cache();
        add_link(&mut router, root, 12, 0, 40);
        (router, root, parent)
    }

    #[test]
    fn lookup_never_uses_lower_preference_link() {
        // Random keys shuffle the map order the old bug depended on.
        for _ in 0..100 {
            let (mut router, _, parent) = stale_coords_router();
            add_link(&mut router, parent, 10, 0, 100); // primary, cost 100 * dist 2
            add_link(&mut router, parent, 11, 1, 1); // backup, cheapest of all
            let mut watermark = u64::MAX;
            // The root link (cost 40 * dist 1) beats the primary.
            assert_eq!(router.lookup(&STALE_COORDS, &mut watermark), Some(12));
        }
    }

    #[test]
    fn traffic_for_us_with_stale_coords_is_delivered() {
        let (mut router, root, _) = stale_coords_router();
        let mut tr = crate::traffic::TrafficPacket::new(root, router.crypto.public_key, vec![1]);
        tr.path = STALE_COORDS.to_vec();
        let actions = router.handle_traffic(tr);
        assert!(matches!(actions[..], [RouterAction::DeliverTraffic { .. }]), "{:?}", actions);
    }

    #[test]
    fn traffic_for_others_is_still_forwarded() {
        let (mut router, root, _) = stale_coords_router();
        let mut tr = crate::traffic::TrafficPacket::new(root, [7u8; 32], vec![1]);
        tr.path = STALE_COORDS.to_vec();
        let actions = router.handle_traffic(tr);
        assert!(matches!(actions[..], [RouterAction::SendTraffic { peer_id: 12, .. }]), "{:?}", actions);
    }

    #[test]
    fn notify_for_us_with_stale_coords_is_accepted() {
        let (mut router, root, _) = stale_coords_router();
        let source = Crypto::new(SigningKey::generate(&mut OsRng));
        let xform = router.blooms.x_key(&source.public_key, &router.bloom_transform);
        router.pathfinder.ensure_rumor(xform);
        let mut info = crate::pathfinder::OwnPathInfo { seq: 5, path: vec![3], sig: [0u8; 64] };
        info.sign(&source);
        let notify = wire::PathNotify {
            path: STALE_COORDS.to_vec(),
            watermark: u64::MAX,
            source: source.public_key,
            dest: router.crypto.public_key,
            info: wire::PathNotifyInfo { seq: info.seq, path: info.path, sig: info.sig },
        };
        router.handle_notify(&root, &notify);
        assert!(router.pathfinder.paths.contains_key(&source.public_key));
    }

    #[test]
    fn broken_for_us_with_stale_coords_is_accepted() {
        let (mut router, _, _) = stale_coords_router();
        let dest = [7u8; 32];
        router.pathfinder.learn_path_from_traffic(&dest, &[3]);
        router.handle_broken(&wire::PathBroken {
            path: STALE_COORDS.to_vec(),
            watermark: u64::MAX,
            source: router.crypto.public_key,
            dest,
        });
        assert!(router.pathfinder.paths[&dest].broken);
    }

    #[test]
    fn fix_adopts_new_port_from_same_parent() {
        let (mut router, _, parent) = stale_coords_router();
        let self_key = router.crypto.public_key;
        add_link(&mut router, parent, 10, 0, 10);
        (router.refresh, router.do_root1, router.do_root2) = (false, false, false);

        let mut res = SigResState { seq: 2, nonce: 0, port: 2, psig: [0u8; 64] };
        router.responses.insert(parent, res.clone());
        router.fix();
        assert_eq!(router.infos[&self_key].seq, 1, "unchanged port must not re-announce");

        res.port = 7;
        router.responses.insert(parent, res);
        router.fix();
        assert_eq!(router.infos[&self_key].parent, parent);
        assert_eq!(router.infos[&self_key].port, 7);
    }

    fn signed_sig_res(parent: &Crypto, node: &PublicKey, port: PeerPort) -> wire::SigRes {
        let bs = Router::sig_res_bytes_for_sig(node, &parent.public_key, 1, 42, port);
        wire::SigRes { seq: 1, nonce: 42, port, psig: parent.sign(&bs) }
    }

    #[test]
    fn sig_res_check_accepts_valid() {
        let parent = Crypto::new(SigningKey::generate(&mut OsRng));
        let node = Crypto::new(SigningKey::generate(&mut OsRng)).public_key;
        let res = signed_sig_res(&parent, &node, 5);
        assert!(Router::check_sig_res(&res, &node, &parent.public_key));
    }

    #[test]
    fn sig_res_check_rejects_bad_signature() {
        let parent = Crypto::new(SigningKey::generate(&mut OsRng));
        let node = Crypto::new(SigningKey::generate(&mut OsRng)).public_key;
        let mut res = signed_sig_res(&parent, &node, 5);
        res.nonce += 1;
        assert!(!Router::check_sig_res(&res, &node, &parent.public_key));
    }

    #[test]
    fn sig_res_check_rejects_port_zero_for_non_root() {
        let parent = Crypto::new(SigningKey::generate(&mut OsRng));
        let node = Crypto::new(SigningKey::generate(&mut OsRng)).public_key;
        // Validly signed, but port 0 is reserved for a root's self-announce.
        let res = signed_sig_res(&parent, &node, 0);
        assert!(!Router::check_sig_res(&res, &node, &parent.public_key));
    }

    #[test]
    fn sig_res_check_accepts_port_zero_for_self() {
        let root = Crypto::new(SigningKey::generate(&mut OsRng));
        let res = signed_sig_res(&root, &root.public_key, 0);
        assert!(Router::check_sig_res(&res, &root.public_key, &root.public_key));
    }

    #[test]
    fn announce_check_valid() {
        let key = SigningKey::generate(&mut OsRng);
        let crypto = Crypto::new(key);

        let mut out = Vec::new();
        out.extend_from_slice(&crypto.public_key);
        out.extend_from_slice(&crypto.public_key);
        wire::encode_uvarint(&mut out, 1);
        wire::encode_uvarint(&mut out, 42);
        wire::encode_uvarint(&mut out, 0);

        let sig = crypto.sign(&out);

        let ann = RouterAnnounce {
            key: crypto.public_key,
            parent: crypto.public_key,
            seq: 1,
            nonce: 42,
            port: 0,
            psig: sig,
            sig,
        };

        assert!(ann.check());
    }
}
