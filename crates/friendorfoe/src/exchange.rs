//! Authenticated, host-transported detection events. No sockets, storage,
//! background tasks or retry loops. The host delivers frames in sender order.
use crate::crypto::{ct_eq, CryptoProvider};
use crate::engine::Mode;
use crate::policy::{PolicyConfig, PolicyPrincipal};
use crate::sha256::sha256;
use crate::shunt::EvidenceScore;
use std::collections::{HashMap, VecDeque};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex, PoisonError,
};

const CAPACITY: usize = 4096;
const SENDERS: usize = 256;
const MAX_AGE: f64 = 60.;
// v1, network byte order. Header (38 bytes) = magic, generation, sender,
// sequence, timestamp, enforcement bit, event kind. The 72-byte payload
// holds a session digest, eight category weights and absolute expiry, or
// three keyed fingerprints with zero padding. The final 32 bytes are the MAC.
// Kinds 0/11: score/review, 1/10: admitted/refused partition, 2..9: workflow.
const BODY: usize = 110;
const FRAME: usize = BODY + 32;

/// Use a dedicated random key shared by trusted replicas. Assign each
/// process incarnation a unique nonzero sender ID. Rotate generation across
/// the fleet when resetting history or replacing policy.
pub struct ExchangeConfig {
    pub key: [u8; 32],
    pub sender: u64,
    pub generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeError {
    Disabled,
    InvalidConfig,
    InvalidFrame,
    Authentication,
    WrongGeneration,
    WrongMode,
    Loopback,
    Replay,
    Expired,
    Future,
    SenderCapacity,
    InvalidClock,
}

impl std::fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "state exchange: {self:?}")
    }
}
impl std::error::Error for ExchangeError {}

impl std::fmt::Debug for Batch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Batch")
            .field("frame_count", &self.frames.len())
            .field("dropped", &self.dropped)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Receipt {
    pub sender: u64,
    pub sequence: u64,
    /// Missing events since the previous sequence, starting at one.
    pub missed: u64,
}

#[derive(Default)]
#[must_use = "a drained batch must be delivered or its events are lost"]
pub struct Batch {
    pub frames: Vec<Vec<u8>>,
    /// Events discarded since the last drain. Local screening continues.
    pub dropped: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct ReadKey {
    pub scope: u64,
    pub principal: u64,
    pub resource: u64,
}

pub(crate) enum Event {
    Partition(ReadKey, bool),
    Campaign(ReadKey, usize),
    Score(String, EvidenceScore, f64),
}

#[derive(Default)]
struct Outbox {
    next: [u64; 2],
    dropped: u64,
    frames: VecDeque<[u8; BODY]>,
}

pub(crate) struct Exchange {
    key: [u8; 32],
    sender: u64,
    generation: u64,
    crypto: Arc<dyn CryptoProvider>,
    active: AtomicBool,
    outbox: Mutex<Outbox>,
    received: Mutex<HashMap<(u64, bool), u64>>,
}

impl std::fmt::Debug for Exchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Exchange")
            .field("sender", &self.sender)
            .finish_non_exhaustive()
    }
}

fn number(data: &[u8]) -> u64 {
    u64::from_be_bytes(data[..8].try_into().unwrap())
}

impl ExchangeConfig {
    fn validate(&self) -> Result<(), ExchangeError> {
        if self.sender == 0 || self.generation == 0 || self.key == [0; 32] {
            return Err(ExchangeError::InvalidConfig);
        }
        Ok(())
    }
}

impl Exchange {
    pub(crate) fn new(
        config: ExchangeConfig,
        policy: &PolicyConfig,
        crypto: Arc<dyn CryptoProvider>,
    ) -> Result<Self, ExchangeError> {
        config.validate()?;
        let mut domain = b"friendorfoe/state/v1".to_vec();
        domain.extend(config.generation.to_be_bytes());
        domain.extend(sha256(policy.canonical_unsigned_json().as_bytes()));
        let key = crypto.hmac_sha256(&config.key, &domain);
        Ok(Self {
            key,
            sender: config.sender,
            generation: config.generation,
            crypto,
            active: AtomicBool::new(true),
            outbox: Mutex::default(),
            received: Mutex::default(),
        })
    }

    pub(crate) fn disable(&self) {
        self.active.store(false, Ordering::Release);
    }
    fn enabled(&self) -> Result<(), ExchangeError> {
        self.active
            .load(Ordering::Acquire)
            .then_some(())
            .ok_or(ExchangeError::Disabled)
    }

    pub(crate) fn read_key(&self, who: &PolicyPrincipal, resource: &str) -> ReadKey {
        let tag = |kind: u8, value: &str| {
            let mut data = vec![kind];
            data.extend((who.scope.len() as u64).to_be_bytes());
            data.extend(who.scope.as_bytes());
            data.extend(value.as_bytes());
            number(&self.crypto.hmac_sha256(&self.key, &data))
        };
        ReadKey {
            scope: tag(1, ""),
            principal: tag(2, &who.principal_id),
            resource: tag(3, resource),
        }
    }

    fn emit(&self, enforce: bool, at: f64, kind: u8, payload: impl FnOnce(&mut [u8])) {
        if self.enabled().is_err() {
            return;
        }
        let mut out = self.outbox.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(next) = out.next[usize::from(enforce)].checked_add(1) else {
            out.dropped = out.dropped.saturating_add(1);
            return;
        };
        out.next[usize::from(enforce)] = next;
        if out.frames.len() == CAPACITY {
            out.frames.pop_front();
            out.dropped = out.dropped.saturating_add(1);
        }
        let mut body = [0u8; BODY];
        body[..4].copy_from_slice(b"FOF1");
        body[4..12].copy_from_slice(&self.generation.to_be_bytes());
        body[12..20].copy_from_slice(&self.sender.to_be_bytes());
        body[20..28].copy_from_slice(&next.to_be_bytes());
        body[28..36].copy_from_slice(&at.to_be_bytes());
        body[36] = u8::from(enforce);
        body[37] = kind;
        payload(&mut body[38..]);
        out.frames.push_back(body);
    }

    pub(crate) fn partition(&self, enforce: bool, at: f64, key: ReadKey, denied: bool) {
        self.read(enforce, at, key, if denied { 10 } else { 1 });
    }
    pub(crate) fn campaign(&self, enforce: bool, at: f64, key: ReadKey, step: usize) {
        self.read(enforce, at, key, 2 + step as u8);
    }
    fn read(&self, enforce: bool, at: f64, key: ReadKey, kind: u8) {
        self.emit(enforce, at, kind, |p| {
            p[..8].copy_from_slice(&key.scope.to_be_bytes());
            p[8..16].copy_from_slice(&key.principal.to_be_bytes());
            p[16..24].copy_from_slice(&key.resource.to_be_bytes());
        });
    }

    pub(crate) fn score(
        &self,
        enforce: bool,
        at: f64,
        id: &str,
        points: EvidenceScore,
        until: f64,
    ) {
        if id.len() != 64 || id.bytes().any(|ch| ch.is_ascii_uppercase()) {
            return;
        }
        let Ok(hash) = crate::crypto::decode_hex_fixed::<32>(id) else {
            return;
        };
        self.emit(enforce, at, if points.reviewed { 11 } else { 0 }, |p| {
            p[..32].copy_from_slice(&hash);
            for (chunk, v) in p[32..64].chunks_mut(4).zip([
                points.additive,
                points.automation,
                points.collection,
                points.mutations,
                points.workflow,
                points.authorization,
                points.coordination,
                points.deception,
            ]) {
                chunk.copy_from_slice(&v.to_be_bytes());
            }
            p[64..].copy_from_slice(&until.to_be_bytes());
        });
    }

    pub(crate) fn drain(&self) -> Result<Batch, ExchangeError> {
        self.enabled()?;
        let mut out = self.outbox.lock().unwrap_or_else(PoisonError::into_inner);
        let dropped = std::mem::take(&mut out.dropped);
        let events = std::mem::take(&mut out.frames);
        drop(out);
        let frames = events
            .into_iter()
            .map(|body| {
                let mut bytes = Vec::with_capacity(FRAME);
                bytes.extend(body);
                bytes.extend(self.crypto.hmac_sha256(&self.key, &body));
                bytes
            })
            .collect();
        Ok(Batch { frames, dropped })
    }

    pub(crate) fn receive(
        &self,
        bytes: &[u8],
        mode: Mode,
        now: f64,
        apply: impl FnOnce(Event, f64) -> Result<(), ExchangeError>,
    ) -> Result<Receipt, ExchangeError> {
        use ExchangeError::*;
        self.enabled()?;
        if bytes.len() != FRAME || &bytes[..4] != b"FOF1" {
            return Err(InvalidFrame);
        }
        if number(&bytes[4..]) != self.generation {
            return Err(WrongGeneration);
        }
        let mac = self.crypto.hmac_sha256(&self.key, &bytes[..BODY]);
        if !ct_eq(&mac, &bytes[BODY..]) {
            return Err(Authentication);
        }
        let sender = number(&bytes[12..]);
        let sequence = number(&bytes[20..]);
        let at = f64::from_bits(number(&bytes[28..]));
        let enforce = mode == Mode::Enforce;
        if bytes[36] != u8::from(enforce) {
            return Err(WrongMode);
        }
        if sender == self.sender {
            return Err(Loopback);
        }
        if !at.is_finite() || at < 0. || sequence == 0 || sender == 0 {
            return Err(InvalidFrame);
        }
        if !now.is_finite() || now < 0. {
            return Err(InvalidClock);
        }
        if at > now {
            return Err(Future);
        }
        if now - at > MAX_AGE {
            return Err(Expired);
        }
        let p = &bytes[38..BODY];
        let event = match bytes[37] {
            0 | 11 => {
                let v = |i: usize| i32::from_be_bytes(p[i..i + 4].try_into().unwrap());
                let points = EvidenceScore {
                    additive: v(32),
                    automation: v(36),
                    collection: v(40),
                    mutations: v(44),
                    workflow: v(48),
                    authorization: v(52),
                    coordination: v(56),
                    deception: v(60),
                    reviewed: bytes[37] == 11,
                };
                let until = f64::from_bits(number(&p[64..]));
                if !until.is_finite() || until < 0. {
                    return Err(InvalidFrame);
                }
                Event::Score(crate::crypto::hex_lower(&p[..32]), points, until)
            }
            kind @ 1..=10 => {
                let key = ReadKey {
                    scope: number(p),
                    principal: number(&p[8..]),
                    resource: number(&p[16..]),
                };
                if kind == 1 || kind == 10 {
                    Event::Partition(key, kind == 10)
                } else {
                    Event::Campaign(key, usize::from(kind - 2))
                }
            }
            _ => return Err(InvalidFrame),
        };
        // Serialize validation and application. Imports never enqueue events.
        let mut seen = self.received.lock().unwrap_or_else(PoisonError::into_inner);
        let previous = seen.get(&(sender, enforce)).copied().unwrap_or(0);
        if sequence <= previous {
            return Err(Replay);
        }
        if previous == 0 && seen.len() >= SENDERS {
            return Err(SenderCapacity);
        }
        apply(event, at)?;
        seen.insert((sender, enforce), sequence);
        Ok(Receipt {
            sender,
            sequence,
            missed: sequence - previous - 1,
        })
    }
}

#[test]
fn rejects_uninitialized_key_before_derivation() {
    let config = ExchangeConfig {
        sender: 1,
        generation: 1,
        key: [0; 32],
    };
    assert_eq!(config.validate(), Err(ExchangeError::InvalidConfig));
}
