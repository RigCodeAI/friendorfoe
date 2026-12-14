# Evaluation limits

The [published studies](behavior-bench/EVIDENCE.md) cover one dispatch API
and scripted human sessions. They cannot estimate how often an ordinary
job in another service will trigger a false alarm.

## Check your workload

1. Run the [matched example](behavior-bench/README.md) to see how a policy
   affects both unauthorized actions and legitimate work.
2. [Compare two policies locally](behavior-bench/validation/STUDY.md).
   Include real users and automation using human credentials. Keep the
   recordings separate from policy tuning. Record which writes completed
   and what data callers received before any intervention.
3. [Measure latency](behavior-bench/REPLAY.md#calibrate-overlapping-limits-under-load)
   on your deployment hardware. Include simultaneous requests and the cost
   of buffering replies in the [HTTP adapters](docs/adapters.md).

## Deployment boundaries

The [SQLite adapter](integrations/shared/README.md) coordinates workers on
one host. A multi-host store needs separate tests for partitions, failover
and recovery. Review the [capacity limits](docs/compatibility.md) and
verify how the application handles a refusal before enabling enforcement.
