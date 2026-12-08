# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/).

## Unreleased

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
