# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's
**Report a vulnerability** button on the repository's Security tab, which
opens a private advisory visible only to the maintainers.

Include what you can of:

- the affected version or commit;
- a request, policy bundle or input that reproduces the problem;
- what you expected and what happened.

We aim to acknowledge a report within three working days.

## What counts

This is a detection library, so two kinds of report matter:

- **Defects in the library itself:** a panic, hang, unbounded memory growth,
  or a way to make the engine reach different decisions for the same input.
- **Bypasses:** an input that an enabled layer documents as detected but
  misses, or a way to get another caller blocked.

A payload the library was never designed to catch is a feature request, and is
welcome as an ordinary issue.

## Scope

The library performs no I/O and holds no secrets beyond what the host passes
in. Cryptography is delegated to the host through `CryptoProvider`; weaknesses
in a host's provider are the host's to fix.
