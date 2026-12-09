# friendorfoe and Rig Shield

friendorfoe is built and maintained by [Rig](https://rig.ai) (Cortex Coding,
Corp.). Rig also sells Rig Shield, a product built on this library. This page says
what is in each.

## The short version

friendorfoe looks at traffic you hand it and returns findings. The library
never acts on them, and the Envoy sidecar here can only refuse a request.
Rig Shield is what gives a diverted session somewhere to go, and what happens
after.

| | friendorfoe | Rig Shield |
|---|---|---|
| Form | A library you embed, plus an Envoy sidecar | A proxy in front of your service, with no change to its code |
| On a finding | Returns a recommendation to deny or divert. The sidecar can refuse | Refuses, or moves the session to a decoy |
| Decoys | Can plant a decoy record in a response and notice it coming back | Runs a decoy copy of the application for diverted sessions, with watermarked data and writes kept separate per session |
| Records | Returns each finding to your code | A tamper-evident audit log and a live dashboard |
| Policies | Reads and verifies a signed policy you write | Generates a policy from an OpenAPI description and signs it |
| After detection | Nothing | Drafts a fix for the flaw that was probed and rolls it out to a standby copy |
| Cost | Free under the licence below | Paid |

This table lists what each one does. It makes no claim that Rig Shield detects
more: detection in Rig Shield is this library, with the same
[measured limits](README.md#what-is-and-is-not-validated).

## What you can rely on

- **No account, key or network call.** The library and everything in this
  repository run offline. Nothing here reports to Rig.
- **Nothing moves out.** What is in the library today stays in the library.
  Features will not be removed from it to be sold in Rig Shield.
- **The licence is the only restriction.** Under
  [PolyForm Shield](LICENSE.md) you may use, modify and redistribute
  friendorfoe to defend your own systems. You may not use it to provide a
  product that competes with it or with a product Rig offers using it. That
  makes it source-available, not open source.

## When you would want Rig Shield

If a finding says "divert" and you have nowhere to divert to, or you want the
proxy, the decoy and the audit trail run for you. To talk about it, see
[rig.ai](https://rig.ai).
