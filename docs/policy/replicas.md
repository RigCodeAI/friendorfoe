# Share evidence between replicas

[Policy guide](../../POLICY.md) · [Validate a policy](../../POLICY.md#validate-and-deploy)

The Rust engine and facade can exchange authenticated events through a
host-managed transport. This is opt-in. Each replica still makes local
decisions. A decision can use remote evidence only after it arrives.

| Shared | Stays local |
|---|---|
| Session score contributions, category maxima and sticky diversions | Request histories, timing samples, workflow prerequisites, approval proofs and canaries |
| Scoped partitioned reads and evidence of a shared read breach | Token, task, response and long-horizon counters, adaptive and peer histories |
| Ordered campaign steps on known resources | Ownership, serialization leases, baseline learning and catalog state |

Use a single authoritative owner for limits that must hold across
simultaneous calls. Keep related traffic together for detectors that
depend on local histories. A remote score can help reach a threshold,
but two fragments of a burst that individually score nothing still
require a common engine to recognize the burst.

## Integration

Use the same verified policy, scoring configuration, generation and
dedicated random 32-byte key on trusted replicas. Give each process
incarnation a different nonzero sender ID. Enable exchange on fresh
engines before serving requests. With the Rust facade, enable it before
cloning the detector.

```rust
use friendorfoe_facade::{Detector, ExchangeConfig, ExchangeError};

fn configure(detector: &mut Detector, key: [u8; 32], sender: u64, generation: u64)
    -> Result<(), ExchangeError>
{
    detector.enable_exchange(ExchangeConfig { key, sender, generation })
}
```

1. After screening and response handling, call `detector.drain_exchange()?`
   on the producer. One ordered publisher should own draining. Check
   `batch.dropped` and retain `batch.frames` until the host has delivered
   each frame to every other replica. A drain transfers ownership to the
   host. Imported frames are never emitted again.
2. Deliver frames in order over a private authenticated channel. Each
   recipient calls `detector.apply_exchange(&frame)?`. The core engine's
   equivalent takes the intended `Mode` as a second argument. Keep observe
   and enforce streams separate. The receipt gives the sender, sequence
   and number of skipped events. Record gaps and drops as coverage loss.
3. Treat `Replay` as an already processed or out-of-order sequence. A
   later sequence advances the watermark even across a gap. Older frames
   cannot fill it afterward. Retry `Future` only when the receiver clock
   catches up. Never retry a rejected frame in a different mode.
4. Synchronize clocks. Events older than 60 seconds are rejected, and
   shorter read windows also apply. Scores age from their original times.
   Late workflow steps cannot reverse a more recent sequence. Simultaneous,
   missing or reordered traffic may produce different decisions on peers.

## Trust and lifecycle

The core delegates HMAC-SHA256 to its crypto provider. Each 142-byte
frame is bound to the canonical policy, generation, sender, sequence,
timestamp and mode. Read events use keyed scope, principal and resource
fingerprints. Score events carry the session digest, numeric contributions
and any expiry. Frames are linkable and authenticated without encryption.
Keep them confidential. Anyone with the shared key can produce events
for the deployment. Never use a token or policy signing secret here.

The queue holds 4,096 events and drops the oldest on overflow. Each
receiver tracks 256 sender/mode streams and rejects new streams at
capacity. State is in memory. A restart loses local history and inbound
watermarks. Coordinate a fresh nonzero generation across peers when
resetting history or replacing policy, and discard old frames. Taking
`Engine::policy_mut()` or replacing policy disables exchange on that
engine. Rebuild it to resume sharing.

See the [three-replica replay](../../behavior-bench/FIXTURES.md#three-replica-replay)
and [integration tests](../../crates/friendorfoe-bench/tests/exchange.rs).

For durable grants and in-flight response limits use the separate
[shared authorization adapter](../../integrations/shared/README.md).
