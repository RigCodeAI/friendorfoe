# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/).

## Unreleased

## [0.3.0] - 2026-12-07

### Added

- Node.js bindings over the facade, with TypeScript types, under
  `bindings/node`, published to npm as `@rigcodeai/friendorfoe` with prebuilt
  binaries for Linux, macOS and Windows.
- An Envoy external-processing (`ext_proc`) sidecar under
  `integrations/envoy`, with a container image definition, an example Envoy
  configuration and a test that runs it behind a real Envoy. It refuses
  blocked requests and responses, adds decoys to response bodies, reports
  findings as JSON lines, reloads its policy on `SIGHUP`, and observes unless
  set to enforce.
- Long-window budgets for authenticated principals: a `long_horizon` block in
  a behavioural envelope caps the distinct resources, requests and response
  rows one principal may reach over a window of a minute to a week. The
  30-second envelope cannot see a caller who slows down; these can. Budgets
  follow the principal, so a fresh token does not reset them, and they are
  checked before the upstream call as well as after the response. Findings:
  `long_horizon_resource_budget`, `long_horizon_request_budget` and
  `long_horizon_row_budget`.
- `Engine::review_sessions`, an off-path review a host runs on a timer. It
  returns every tracked principal's long-window record and flags
  `sustained_enumeration` when nearly all of a principal's requests reached
  for something it had not touched before. In `Mode::Enforce` it diverts the
  flagged principal's session.
- `token_rules` in a policy: `require_expiry` and `max_lifetime_seconds`
  refuse bearer tokens that never expire or stay valid too long, and
  `required_for_actor_classes` refuses a caller of a listed class that has no
  token carrying capability limits, even behind a certificate
  (`capability_token_required`).

### Changed

- `BehavioralEnvelope` gained `long_horizon`, `PolicyConfig` gained
  `token_rules`, `JwtClaims` gained `exp`, and `TrafficStep` gained
  `response_rows`. Code that builds any of them field by field needs the new
  field; policies and tokens that do not use the new settings behave, and
  hash, exactly as before.

## [0.2.0] - 2026-12-07

### Added

- `friendorfoe-facade`: a flat, owned-data API (`Detector`, `check_request`,
  `check_response`) with HMAC-SHA256 and Ed25519 built in, plus `seal_policy`
  for computing a policy's digest and signature.
- Python bindings over the facade, under `bindings/python`, published to PyPI
  as `friendorfoe-detect` (import `friendorfoe`).
- Release builds of the Python package for Linux, macOS and Windows, uploaded
  to PyPI when a version is tagged.
- `SerialLease::detach`, for hosts that cannot hold a borrow of the engine
  across the upstream call.

### Changed

- Injection findings are reported as `sql_injection` and `command_injection`
  (previously `sqli_turn0_invariant` and `cmdi_turn0_invariant`).
- The licence now carries its copyright notice.

## [0.1.0] - 2026-12-07

### Added

- The staged, I/O-free engine: `begin`, `screen`, `guard`, `evaluate_response`
  and `evaluate_mirror`, plus `screen_upgrade` for WebSocket sessions.
- `CustomLayer`, `CryptoProvider` and `Clock` traits for host-supplied
  detection, cryptography and time.
- Typed errors for JSON, hex, base64, JWT and policy loading.
- Blind SQL-injection rules (time delays, numeric boolean tests, column-count
  probes), a sensitive-file check, and binary-path and shell-call rules for
  command injection.
- Eight fuzz targets, a criterion benchmark suite, and an evaluator for the
  public HttpParamsDataset.
- A `test-util` feature exposing a reference crypto provider and sample policy.

### Changed

- Wire vocabulary is now product-neutral. Policy principals use `principal_id`
  and `scope` (the earlier `unit_id` and `sector` still load); the partition
  claim in tokens is `principal_scope` (`sector` still accepted). Findings are
  reported as `resource_scope_violation` and `sensitive_value_egress`.
- Certificate and session headers are declared by the policy
  (`identity_headers`) and default to `X-Client-Cert` / `X-Principal-Cert`.
- Per-session canary identifiers are an HMAC under a host-supplied key with a
  host-chosen prefix, and are planted only once that key is set.
- Decoy records come from a `DecoyFactory`; the default mirrors a neighbouring
  record and carries no marker field.

### Fixed

- The JSON parser panicked on a `\u` escape followed by a multi-byte
  character, and accepted a sign as a hex digit.
- Score signals and error responses were remembered without limit inside a
  scoring window, so a flood from one session cost growing time and memory.
