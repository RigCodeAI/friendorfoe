# Inspect request values

[Policy guide](../../POLICY.md) · [Replay results](../../behavior-bench/EVIDENCE.md#payload-checks)

These changes require a source build after 0.7.0. Test existing policies in
observe mode before deploying. A valid code example can look identical to
a script submitted to a page that renders HTML.

The invariant layer checks query values, JSON strings inside objects and
arrays, and form values. The HTTP engine also inspects unparsed text bodies
with media type `text/plain`, `text/html`, `application/xhtml+xml` or
`image/svg+xml`. For these bodies it does not infer JSON permissions from
the text. Existing gRPC string and WebSocket text inspection also checks
for active markup. Field rules below apply to HTTP only.

## Name the fields the application understands

This example assumes that the editor displays code as escaped, inert text.
Remove the code exception if that assumption is false.

```json
{
  "policy_name": "editor",
  "payload_fields": {
    "/articles": {
      "query.section": "identifier",
      "body.summary": "prose",
      "body.example": "code",
      "body.link": "url",
      "body.options": "structured"
    }
  }
}
```

| Kind | Behavior |
|---|---|
| Unspecified | Check for script elements, event handlers, script URIs and active style constructs. |
| `prose` | Allow standalone script URI examples. Still check markup. |
| `code` | Skip only the XSS check for this exact string. Earlier checks, including SQL, command, traversal and canary rules, still apply. |
| `identifier` | Accept 1–128 ASCII letters, digits, underscores or hyphens. |
| `url` | Require HTTP(S) with a nonempty authority and no userinfo, or a path starting with a single slash. Reject whitespace, control characters and backslashes. This checks shape only. Validate destinations separately. |
| `structured` | Require a string containing a JSON object or array of at most 65,536 bytes. Parse one embedded document and inspect its string values. Native nested JSON already receives ordinary checks. |

Use up to 256 literal routes, each with 1–64 selectors. The path as passed
to the engine and the field name must match exactly, including case. Pass
the same path and decoded values your handler uses. A selector names one
query parameter or top-level body field. Names allow ASCII letters, digits,
underscores and hyphens up to 128 bytes. Missing fields are optional.
Every occurrence is checked. A configured body field must be a string.
A nested field with the same name does not inherit an exception.

The first failure wins. Active markup produces `cross_site_scripting`
(CWE-79, divert). A field contract violation produces `invalid_payload_field`
(CWE-20, deny). Older policies keep their digests. Existing `raw_text_fields`
does not disable the new markup check.

## Limits

The matcher checks the supplied value and up to two more percent-decoding
passes. Query and form transport decoding happens first. The matcher does
not rewrite forwarded bytes. Repeated decoding can flag literal encoded
examples. Reject ambiguous encodings and malformed bodies in the host.
Inspect unpacked data before passing it to the engine. Multipart files and
arbitrary binary formats have no generic parser here.

These are syntax signals. The library cannot know whether a browser will
execute a value. Escape output for its destination and sanitize permitted
HTML separately. Neither a clean result nor a field exception makes a
value safe to render.
