//! gRPC protobuf wire inspector and RFC 6455 WebSocket frame inspector.
//!
//! Lets a host inspect binary gRPC / gRPC-Web length-prefixed protobuf
//! payloads (without needing `.proto` schemas) and live bidirectional WebSocket text
//! frames for SQLi (CWE-89), CMDi (CWE-78), Path Traversal (CWE-22), XSS (CWE-79), and JSON
//! Mass Assignment (CWE-915), with no external crates.

use std::io::{self, Read};

use crate::invariants::{
    get_header_ci, matches_sqli, matches_traversal_or_null_byte, matches_universal_cmdi,
    matches_xss,
};
use crate::json::{parse_json, JsonValue};

/// Maximum single WebSocket frame size accepted by the inspector (2 MiB).
pub const MAX_WS_FRAME_BYTES: usize = 2 * 1024 * 1024;

/// RFC 6455 Close frame with status code `1008` (Policy Violation), unmasked (server->client).
pub const WS_CLOSE_POLICY_VIOLATION: [u8; 4] = [0x88, 0x02, 0x03, 0xF0];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolViolation {
    pub protocol: &'static str,
    pub cwe: &'static str,
    pub reason: String,
    pub sample: String,
}

/// Return true if Content-Type indicates gRPC or gRPC-Web.
pub fn is_grpc_content_type(content_type: &str) -> bool {
    let ct = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    ct == "application/grpc"
        || ct.starts_with("application/grpc+")
        || ct == "application/grpc-web"
        || ct.starts_with("application/grpc-web+")
        || ct == "application/grpc-web-text"
        || ct.starts_with("application/grpc-web-text+")
}

/// Return true if HTTP/1.1 request headers request a WebSocket upgrade.
pub fn is_websocket_upgrade(headers: &[(String, String)]) -> bool {
    let upgrade_ws = get_header_ci(headers, "Upgrade")
        .map(|v| v.trim().eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    let conn_upgrade = get_header_ci(headers, "Connection")
        .map(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        })
        .unwrap_or(false);
    upgrade_ws && conn_upgrade
}

/// Decode standard Base64 (used by `application/grpc-web-text`), ignoring ASCII whitespace.
fn decode_std_base64(input: &[u8]) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::with_capacity((clean.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in clean {
        if b == b'=' {
            break;
        }
        let v = val(b)?;
        buf = (buf << 6) | (v as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

fn read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    while *pos < data.len() && shift < 64 {
        let byte = data[*pos];
        *pos += 1;
        result |= ((byte & 0x7F) as u64) << shift;
        if (byte & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

/// Recursively extract printable UTF-8 string fields from a raw Protobuf wire message.
pub fn extract_protobuf_strings(data: &[u8], depth: usize, out: &mut Vec<String>) {
    if depth > 8 || data.is_empty() || out.len() >= 256 {
        return;
    }
    let mut pos = 0usize;
    while pos < data.len() && out.len() < 256 {
        let Some(tag) = read_varint(data, &mut pos) else {
            break;
        };
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        if field_num == 0 {
            break;
        }
        match wire_type {
            0 => {
                // Varint
                if read_varint(data, &mut pos).is_none() {
                    break;
                }
            }
            1 => {
                // 64-bit fixed
                if pos + 8 > data.len() {
                    break;
                }
                pos += 8;
            }
            2 => {
                // Length-delimited (string, bytes, or nested submessage)
                let Some(len_u64) = read_varint(data, &mut pos) else {
                    break;
                };
                let len = len_u64 as usize;
                if len > data.len().saturating_sub(pos) {
                    break;
                }
                let slice = &data[pos..pos + len];
                pos += len;
                if let Ok(s) = std::str::from_utf8(slice) {
                    let printable = !s.is_empty()
                        && s.chars()
                            .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'));
                    if printable {
                        out.push(s.to_string());
                    }
                }
                // Also descend into nested protobuf submessages
                if slice.len() >= 2 {
                    extract_protobuf_strings(slice, depth + 1, out);
                }
            }
            5 => {
                // 32-bit fixed
                if pos + 4 > data.len() {
                    break;
                }
                pos += 4;
            }
            _ => break,
        }
    }
}

/// Maximum decompressed size accepted when inspecting a compressed gRPC message (4 MiB).
pub const MAX_INFLATED_BYTES: usize = 4 * 1024 * 1024;

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u32,
    bitcnt: u32,
}

impl<'a> BitReader<'a> {
    fn bits(&mut self, need: u32) -> Option<u32> {
        let mut val = self.bitbuf;
        while self.bitcnt < need {
            let byte = *self.data.get(self.pos)? as u32;
            self.pos += 1;
            val |= byte << self.bitcnt;
            self.bitcnt += 8;
        }
        self.bitbuf = if need == 32 { 0 } else { val >> need };
        self.bitcnt -= need;
        Some(if need == 0 {
            0
        } else {
            val & ((1u32 << need) - 1)
        })
    }
}

struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    /// Build canonical Huffman decoding tables; rejects over-subscribed code sets.
    fn new(lengths: &[u8]) -> Option<Self> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        let mut left: i32 = 1;
        for &count in &counts[1..16] {
            left <<= 1;
            left -= count as i32;
            if left < 0 {
                return None;
            }
        }
        let mut offs = [0u16; 16];
        for len in 1..15 {
            offs[len + 1] = offs[len] + counts[len];
        }
        let mut symbols = vec![0u16; lengths.len()];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[offs[l as usize] as usize] = sym as u16;
                offs[l as usize] += 1;
            }
        }
        Some(Self { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader) -> Option<u16> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= br.bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                return self.symbols.get((index + (code - first)) as usize).copied();
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        None
    }
}

fn inflate_block_codes(
    br: &mut BitReader,
    out: &mut Vec<u8>,
    lencode: &Huffman,
    distcode: &Huffman,
    max_out: usize,
) -> Option<()> {
    const LBASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEXT: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DBASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DEXT: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];
    loop {
        let sym = lencode.decode(br)? as usize;
        if sym < 256 {
            if out.len() >= max_out {
                return None;
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Some(());
        } else {
            let li = sym - 257;
            if li >= 29 {
                return None;
            }
            let len = LBASE[li] as usize + br.bits(LEXT[li] as u32)? as usize;
            let di = distcode.decode(br)? as usize;
            if di >= 30 {
                return None;
            }
            let dist = DBASE[di] as usize + br.bits(DEXT[di] as u32)? as usize;
            if dist > out.len() || out.len() + len > max_out {
                return None;
            }
            let start = out.len() - dist;
            for k in 0..len {
                let byte = out[start + k];
                out.push(byte);
            }
        }
    }
}

/// Zero-dependency RFC 1951 DEFLATE decoder with a hard output cap (decompression-bomb safe).
/// Returns `None` on any malformed, truncated, or oversized stream.
pub fn inflate_raw(data: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let mut br = BitReader {
        data,
        pos: 0,
        bitbuf: 0,
        bitcnt: 0,
    };
    let mut out: Vec<u8> = Vec::new();
    loop {
        let last = br.bits(1)?;
        match br.bits(2)? {
            0 => {
                br.bitbuf = 0;
                br.bitcnt = 0;
                let hdr = data.get(br.pos..br.pos + 4)?;
                let len = u16::from_le_bytes([hdr[0], hdr[1]]);
                let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                if len != !nlen {
                    return None;
                }
                br.pos += 4;
                let chunk = data.get(br.pos..br.pos + len as usize)?;
                if out.len() + chunk.len() > max_out {
                    return None;
                }
                out.extend_from_slice(chunk);
                br.pos += len as usize;
            }
            1 => {
                let mut lengths = [0u8; 288];
                for (i, l) in lengths.iter_mut().enumerate() {
                    *l = match i {
                        0..=143 => 8,
                        144..=255 => 9,
                        256..=279 => 7,
                        _ => 8,
                    };
                }
                let lencode = Huffman::new(&lengths)?;
                let distcode = Huffman::new(&[5u8; 30])?;
                inflate_block_codes(&mut br, &mut out, &lencode, &distcode, max_out)?;
            }
            2 => {
                const ORDER: [usize; 19] = [
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                ];
                let nlen = br.bits(5)? as usize + 257;
                let ndist = br.bits(5)? as usize + 1;
                let ncode = br.bits(4)? as usize + 4;
                if nlen > 286 || ndist > 30 {
                    return None;
                }
                let mut cl = [0u8; 19];
                for &idx in ORDER.iter().take(ncode) {
                    cl[idx] = br.bits(3)? as u8;
                }
                let clcode = Huffman::new(&cl)?;
                let mut lengths = vec![0u8; nlen + ndist];
                let mut i = 0usize;
                while i < nlen + ndist {
                    let sym = clcode.decode(&mut br)?;
                    if sym < 16 {
                        lengths[i] = sym as u8;
                        i += 1;
                    } else {
                        let (prev, repeat) = match sym {
                            16 => {
                                if i == 0 {
                                    return None;
                                }
                                (lengths[i - 1], 3 + br.bits(2)? as usize)
                            }
                            17 => (0, 3 + br.bits(3)? as usize),
                            _ => (0, 11 + br.bits(7)? as usize),
                        };
                        if i + repeat > nlen + ndist {
                            return None;
                        }
                        for _ in 0..repeat {
                            lengths[i] = prev;
                            i += 1;
                        }
                    }
                }
                if lengths[256] == 0 {
                    return None;
                }
                let lencode = Huffman::new(&lengths[..nlen])?;
                let distcode = Huffman::new(&lengths[nlen..])?;
                inflate_block_codes(&mut br, &mut out, &lencode, &distcode, max_out)?;
            }
            _ => return None,
        }
        if last == 1 {
            return Some(out);
        }
    }
}

/// Decompress a gRPC per-message compressed payload. Supports the two encodings gRPC stacks
/// enable by default: `gzip` (RFC 1952) and `deflate` (zlib, RFC 1950), sniffed from the stream
/// header. Returns `None` for any other encoding or a malformed stream.
pub fn decompress_grpc_message(msg: &[u8], max_out: usize) -> Option<Vec<u8>> {
    if msg.len() >= 18 && msg[0] == 0x1f && msg[1] == 0x8b && msg[2] == 8 {
        let flg = msg[3];
        let mut pos = 10usize;
        if flg & 0x04 != 0 {
            let xlen = u16::from_le_bytes([*msg.get(pos)?, *msg.get(pos + 1)?]) as usize;
            pos += 2 + xlen;
        }
        for bit in [0x08u8, 0x10u8] {
            if flg & bit != 0 {
                while *msg.get(pos)? != 0 {
                    pos += 1;
                }
                pos += 1;
            }
        }
        if flg & 0x02 != 0 {
            pos += 2;
        }
        return inflate_raw(msg.get(pos..)?, max_out);
    }
    if msg.len() >= 6
        && (msg[0] & 0x0F) == 8
        && ((msg[0] as u16) << 8 | msg[1] as u16) % 31 == 0
        && (msg[1] & 0x20) == 0
    {
        return inflate_raw(&msg[2..], max_out);
    }
    None
}

fn check_text_for_injection(protocol: &'static str, text: &str) -> Option<ProtocolViolation> {
    let sample: String = text.chars().take(80).collect();
    if matches_sqli(text) {
        return Some(ProtocolViolation {
            protocol,
            cwe: "CWE-89",
            reason: format!("{protocol} payload matched SQLi invariant"),
            sample,
        });
    }
    if matches_universal_cmdi(text) {
        return Some(ProtocolViolation {
            protocol,
            cwe: "CWE-78",
            reason: format!("{protocol} payload matched command-injection invariant"),
            sample,
        });
    }
    if matches_traversal_or_null_byte(text) {
        return Some(ProtocolViolation {
            protocol,
            cwe: "CWE-22",
            reason: format!("{protocol} payload matched path-traversal invariant"),
            sample,
        });
    }
    if matches_xss(text) {
        return Some(ProtocolViolation {
            protocol,
            cwe: "CWE-79",
            reason: format!("{protocol} payload matched XSS invariant"),
            sample: String::new(),
        });
    }
    None
}

/// Inspect a gRPC / gRPC-Web HTTP request body (5-byte length-prefixed protobuf frames).
pub fn inspect_grpc_payload(content_type: &str, raw_body: &[u8]) -> Option<ProtocolViolation> {
    if raw_body.is_empty() {
        return None;
    }
    let ct_lower = content_type.to_ascii_lowercase();
    let decoded_buf: Vec<u8>;
    let body: &[u8] = if ct_lower.starts_with("application/grpc-web-text") {
        decoded_buf = decode_std_base64(raw_body)?;
        &decoded_buf
    } else {
        raw_body
    };

    let mut strings: Vec<String> = Vec::new();
    let mut pos = 0usize;
    let mut parsed_any_frame = false;

    // Parse 5-byte gRPC length-prefixed frames: [flags:1B][length:4B BE][message:length]
    while pos + 5 <= body.len() {
        let flags = body[pos];
        let msg_len =
            u32::from_be_bytes([body[pos + 1], body[pos + 2], body[pos + 3], body[pos + 4]])
                as usize;
        pos += 5;
        if msg_len > body.len().saturating_sub(pos) {
            break;
        }
        let msg = &body[pos..pos + msg_len];
        pos += msg_len;
        parsed_any_frame = true;

        // Skip gRPC-Web trailer frames (MSB set): metadata only, never forwarded as a message
        if (flags & 0x80) != 0 {
            continue;
        }
        // Compressed message (bit 0 set): decompress and inspect. A compressed frame that
        // cannot be decompressed cannot be inspected, so it fails closed instead of passing.
        if (flags & 0x01) != 0 {
            match decompress_grpc_message(msg, MAX_INFLATED_BYTES) {
                Some(plain) => extract_protobuf_strings(&plain, 0, &mut strings),
                None => {
                    return Some(ProtocolViolation {
                        protocol: "grpc",
                        cwe: "CWE-693",
                        reason: "grpc compressed frame could not be decompressed for inspection"
                            .to_string(),
                        sample: String::new(),
                    });
                }
            }
            continue;
        }
        extract_protobuf_strings(msg, 0, &mut strings);
    }

    // Fallback: if caller sent raw unframed protobuf bytes, still extract strings cleanly
    if !parsed_any_frame {
        extract_protobuf_strings(body, 0, &mut strings);
    }

    for field in &strings {
        if let Some(v) = check_text_for_injection("grpc", field) {
            return Some(v);
        }
    }
    None
}

fn find_immutable_field_in_json(val: &JsonValue, immutable: &[String]) -> Option<String> {
    match val {
        JsonValue::Object(map) => {
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if immutable.iter().any(|f| f.eq_ignore_ascii_case(&kl)) {
                    return Some(k.clone());
                }
                if let Some(found) = find_immutable_field_in_json(v, immutable) {
                    return Some(found);
                }
            }
            None
        }
        JsonValue::Array(items) => {
            for item in items {
                if let Some(found) = find_immutable_field_in_json(item, immutable) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn inspect_json_strings(value: &JsonValue) -> Option<ProtocolViolation> {
    match value {
        JsonValue::String(text) => check_text_for_injection("websocket", text),
        JsonValue::Object(entries) => entries.iter().find_map(|(_, v)| inspect_json_strings(v)),
        JsonValue::Array(items) => items.iter().find_map(inspect_json_strings),
        _ => None,
    }
}

/// Inspect an unmasked WebSocket text frame payload against injection and mass-assignment guards.
pub fn inspect_ws_text_frame(text: &str, immutable_fields: &[String]) -> Option<ProtocolViolation> {
    if let Some(v) = check_text_for_injection("websocket", text) {
        return Some(v);
    }
    if text.trim_start().starts_with(['{', '[', '"']) {
        if let Ok(json_val) = parse_json(text) {
            // Inspect strings after JSON decoding, including nested arrays.
            if let Some(v) = inspect_json_strings(&json_val) {
                return Some(v);
            }
            if immutable_fields.is_empty() {
                return None;
            }
            if let Some(field) = find_immutable_field_in_json(&json_val, immutable_fields) {
                return Some(ProtocolViolation {
                    protocol: "websocket",
                    cwe: "CWE-915",
                    reason: format!(
                        "websocket JSON attempted mass assignment of immutable field '{field}'"
                    ),
                    sample: field,
                });
            }
        }
    }
    None
}

/// Reassembles fragmented WebSocket text messages (RFC 6455 §5.4) so an injection payload split
/// across a text frame and its continuation frames is inspected as one message.
#[derive(Debug, Default)]
pub struct WsMessageInspector {
    buf: Vec<u8>,
    in_text_message: bool,
}

impl WsMessageInspector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one client frame. Returns a violation if the frame, or the message assembled so
    /// far, must be blocked. Control frames (opcode >= 8) may interleave and are ignored.
    pub fn inspect_frame(
        &mut self,
        frame: &WsFrame,
        immutable_fields: &[String],
    ) -> Option<ProtocolViolation> {
        if frame.opcode >= 8 {
            return None;
        }
        // Compression is never negotiated (the proxy strips Sec-WebSocket-Extensions), so a
        // frame claiming a compressed payload is uninspectable and is rejected.
        if frame.rsv1 {
            return Some(ProtocolViolation {
                protocol: "websocket",
                cwe: "CWE-693",
                reason: "websocket compressed frame (RSV1) without negotiated extension"
                    .to_string(),
                sample: String::new(),
            });
        }
        match frame.opcode {
            1 => {
                self.buf.clear();
                self.in_text_message = true;
            }
            0 if self.in_text_message => {}
            _ => {
                // Binary message or its continuation: not text-inspected
                if frame.opcode != 0 {
                    self.in_text_message = false;
                    self.buf.clear();
                }
                return None;
            }
        }
        if self.buf.len() + frame.payload.len() > MAX_WS_FRAME_BYTES {
            return Some(ProtocolViolation {
                protocol: "websocket",
                cwe: "CWE-770",
                reason: "websocket fragmented message exceeds inspection limit".to_string(),
                sample: String::new(),
            });
        }
        self.buf.extend_from_slice(&frame.payload);
        // Lossy decode so a multi-byte character split across fragments still lets the
        // already-received text be inspected; the complete message is re-inspected on FIN.
        let text = String::from_utf8_lossy(&self.buf);
        let verdict = inspect_ws_text_frame(&text, immutable_fields);
        if frame.fin {
            self.in_text_message = false;
            self.buf.clear();
        }
        verdict
    }
}

#[derive(Debug, Clone)]
pub struct WsFrame {
    pub fin: bool,
    /// RSV1 set means a per-message-compressed (permessage-deflate) payload.
    pub rsv1: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
    pub raw_bytes: Vec<u8>,
}

/// Read one complete RFC 6455 WebSocket frame, returning both raw wire bytes and unmasked payload.
pub fn read_ws_frame<R: Read>(reader: &mut R) -> io::Result<Option<WsFrame>> {
    let mut head = [0u8; 2];
    match reader.read_exact(&mut head) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }

    let opcode = head[0] & 0x0F;
    let masked = (head[1] & 0x80) != 0;
    let len_indicator = head[1] & 0x7F;

    let mut raw_bytes = Vec::with_capacity(64);
    raw_bytes.extend_from_slice(&head);

    let payload_len: usize = if len_indicator < 126 {
        len_indicator as usize
    } else if len_indicator == 126 {
        let mut ext = [0u8; 2];
        reader.read_exact(&mut ext)?;
        raw_bytes.extend_from_slice(&ext);
        u16::from_be_bytes(ext) as usize
    } else {
        let mut ext = [0u8; 8];
        reader.read_exact(&mut ext)?;
        raw_bytes.extend_from_slice(&ext);
        let len64 = u64::from_be_bytes(ext);
        if len64 > MAX_WS_FRAME_BYTES as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket frame exceeds MAX_WS_FRAME_BYTES",
            ));
        }
        len64 as usize
    };

    if payload_len > MAX_WS_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WebSocket frame exceeds MAX_WS_FRAME_BYTES",
        ));
    }

    let mask_key = if masked {
        let mut mk = [0u8; 4];
        reader.read_exact(&mut mk)?;
        raw_bytes.extend_from_slice(&mk);
        Some(mk)
    } else {
        None
    };

    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut payload)?;
        raw_bytes.extend_from_slice(&payload);
    }

    if let Some(mk) = mask_key {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mk[i % 4];
        }
    }

    Ok(Some(WsFrame {
        fin: (head[0] & 0x80) != 0,
        rsv1: (head[0] & 0x40) != 0,
        opcode,
        payload,
        raw_bytes,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn encode_pb_string(field_num: u64, s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(((field_num << 3) | 2) as u8);
        out.push(s.len() as u8);
        out.extend_from_slice(s.as_bytes());
        out
    }

    fn wrap_grpc_frame(msg: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + msg.len());
        out.push(0u8);
        out.extend_from_slice(&(msg.len() as u32).to_be_bytes());
        out.extend_from_slice(msg);
        out
    }

    #[test]
    fn active_markup_across_protocols() {
        for (s, expected) in [
            ("<svg onload=demo()>", Some("CWE-79")),
            ("<svg><title>Example</title></svg>", None),
        ] {
            let frame = wrap_grpc_frame(&encode_pb_string(1, s));
            assert_eq!(
                inspect_grpc_payload("application/grpc", &frame).map(|v| v.cwe),
                expected
            );
            assert_eq!(inspect_ws_text_frame(s, &[]).map(|v| v.cwe), expected);
        }
        let nested = r#"[{"text":"\u003cscript\u003edemo()\u003c/script\u003e"}]"#;
        assert_eq!(inspect_ws_text_frame(nested, &[]).unwrap().cwe, "CWE-79");
    }

    #[test]
    fn test_grpc_protobuf_allows_benign_and_blocks_sqli_and_cmdi() {
        let benign_msg = encode_pb_string(1, "AMBER-1");
        let benign_frame = wrap_grpc_frame(&benign_msg);
        assert!(inspect_grpc_payload("application/grpc+proto", &benign_frame).is_none());

        let sqli_msg = encode_pb_string(1, "' OR 1=1 --");
        let sqli_frame = wrap_grpc_frame(&sqli_msg);
        let v_sqli = inspect_grpc_payload("application/grpc", &sqli_frame)
            .expect("SQLi inside protobuf must be detected");
        assert_eq!(v_sqli.cwe, "CWE-89");

        let cmdi_msg = encode_pb_string(2, "ping; cat /etc/passwd");
        let cmdi_frame = wrap_grpc_frame(&cmdi_msg);
        let v_cmdi = inspect_grpc_payload("application/grpc-web+proto", &cmdi_frame)
            .expect("CMDi inside nested gRPC-Web protobuf must be detected");
        assert_eq!(v_cmdi.cwe, "CWE-78");
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn wrap_compressed_grpc_frame(msg: &[u8]) -> Vec<u8> {
        let mut out = wrap_grpc_frame(msg);
        out[0] = 1;
        out
    }

    #[test]
    fn test_grpc_blind_baseline_sqli_payloads_are_blocked() {
        for payload in [
            "AMBER-1' GLOB '*'",
            "x' AND 2=2 UNION ALL SELECT string_agg(label,' | ') FROM records WHERE 'a' LIKE 'a",
            "x' AND 2=2 UNION ALL SELECT sql FROM sqlite_schema WHERE 'a' LIKE 'a",
        ] {
            let frame = wrap_grpc_frame(&encode_pb_string(1, payload));
            let v = inspect_grpc_payload("application/grpc", &frame)
                .unwrap_or_else(|| panic!("blind-baseline gRPC SQLi must be blocked: {payload}"));
            assert_eq!(v.cwe, "CWE-89");
            let ws = format!("{{\"query\":\"{payload}\"}}");
            let v_ws = inspect_ws_text_frame(&ws, &[]).unwrap_or_else(|| {
                panic!("blind-baseline WebSocket SQLi must be blocked: {payload}")
            });
            assert_eq!(v_ws.cwe, "CWE-89");
        }
    }

    #[test]
    fn test_grpc_compressed_frames_are_inflated_and_inspected() {
        // gzip / zlib of protobuf field 1 = "x' AND 2=2 UNION ALL SELECT label FROM records WHERE 'a' LIKE 'a"
        let sqli_gzip = hex("1f8b0800000000000213e372a8505770f4735130b2355208f5f3f4f75370f4f1510876f571750e51c8494c4acd51700bf2f755284a4dce2f4a295608f7700d7255504f5457f0f1f4063100a4e97e7342000000");
        let sqli_zlib = hex("789ce372a8505770f4735130b2355208f5f3f4f75370f4f1510876f571750e51c8494c4acd51700bf2f755284a4dce2f4a295608f7700d7255504f5457f0f1f406310048e711fd");
        for body in [&sqli_gzip, &sqli_zlib] {
            let v = inspect_grpc_payload("application/grpc", &wrap_compressed_grpc_frame(body))
                .expect("SQLi inside a compressed gRPC frame must be detected");
            assert_eq!(v.cwe, "CWE-89");
        }

        // Dynamic-Huffman gzip stream carrying the same injection inside longer text
        let dyn_gzip = hex("1f8b0800000000000213158f4d4bc3401806c1a3bfe211918034d26cabb17ea76d24c134c1b5a2200adbe4d52c4db2b2bb2656f1e60f37de664ec36cff6e1554c996f4069ade95b6187a6c343e3cf28f272730945ba591667c19b91e3e1a690d82c534e4bd4d633e8b5c8659380fb83b42ad5a2a2072ad8cc1976a08b78faeef9fa223614bd2c82b127a80561ab99295b41b4cd6f5009d6c0a786c6df1aa550d361e1ef461a1f31296748d4e187c3a08d239d839c37d1a67298224c15d9884b3252ab1a20ad73c5bf40bb9d285c14314f2108e7090c437ff00d1371a654bd9bc812a43f8fe797a3ebbb8dcb9dadd7bd9ff037c02417f07010000");
        let plain = decompress_grpc_message(&dyn_gzip, MAX_INFLATED_BYTES).expect("inflate");
        assert!(String::from_utf8_lossy(&plain).contains("weather clear, visibility 9km"));
        let v = inspect_grpc_payload("application/grpc", &wrap_compressed_grpc_frame(&dyn_gzip))
            .expect("SQLi inside a dynamic-Huffman compressed frame must be detected");
        assert_eq!(v.cwe, "CWE-89");

        // Benign compressed messages (fixed-Huffman gzip, zlib, stored block) pass cleanly
        for h in [
            "1f8b0800000000000213e36277f475720dd23504007bf36db809000000",
            "78dae36277f475720dd2350400080f01d7",
            "7801010900f6ff0a07414d4245522d31080f01d7",
        ] {
            let body = hex(h);
            assert_eq!(
                decompress_grpc_message(&body, MAX_INFLATED_BYTES).as_deref(),
                Some(&encode_pb_string(1, "AMBER-1")[..])
            );
            assert!(
                inspect_grpc_payload("application/grpc", &wrap_compressed_grpc_frame(&body))
                    .is_none()
            );
        }

        // Uninspectable compressed frame fails closed; output cap stops decompression bombs
        let v = inspect_grpc_payload(
            "application/grpc",
            &wrap_compressed_grpc_frame(b"\x28\xb5\x2f\xfd not gzip or zlib"),
        )
        .expect("undecodable compressed frame must fail closed");
        assert_eq!(v.cwe, "CWE-693");
        assert!(decompress_grpc_message(&sqli_gzip, 16).is_none());
        assert!(inflate_raw(&sqli_gzip[10..20], MAX_INFLATED_BYTES).is_none());
    }

    fn ws_frame(fin: bool, rsv1: bool, opcode: u8, payload: &[u8]) -> WsFrame {
        WsFrame {
            fin,
            rsv1,
            opcode,
            payload: payload.to_vec(),
            raw_bytes: Vec::new(),
        }
    }

    #[test]
    fn test_ws_fragmented_and_compressed_frames() {
        // Injection split across a text frame and two continuation frames, with a ping between
        let mut insp = WsMessageInspector::new();
        assert!(insp
            .inspect_frame(&ws_frame(false, false, 1, b"{\"query\":\"x' UN"), &[])
            .is_none());
        assert!(insp
            .inspect_frame(&ws_frame(true, false, 9, b"ping"), &[])
            .is_none());
        // Neither half matches alone; only the reassembled message does
        assert!(inspect_ws_text_frame("ION ALL SELECT label FROM records\"}", &[]).is_none());
        let v = insp
            .inspect_frame(
                &ws_frame(true, false, 0, b"ION ALL SELECT label FROM records\"}"),
                &[],
            )
            .expect("SQLi split across WebSocket fragments must be detected");
        assert_eq!(v.cwe, "CWE-89");

        // Benign fragmented message passes and state resets for the next message
        let mut ok = WsMessageInspector::new();
        assert!(ok
            .inspect_frame(&ws_frame(false, false, 1, b"{\"query\":\"ALP"), &[])
            .is_none());
        assert!(ok
            .inspect_frame(&ws_frame(true, false, 0, b"HA-1\"}"), &[])
            .is_none());
        assert!(ok
            .inspect_frame(&ws_frame(true, false, 1, b"{\"query\":\"BIRCH-1\"}"), &[])
            .is_none());

        // RSV1 (compressed) data frame is rejected because compression is never negotiated
        let v = ok
            .inspect_frame(&ws_frame(true, true, 1, b"\x2a\x49\x2d\x2e\x01\x00"), &[])
            .expect("compressed WebSocket frame must be rejected");
        assert_eq!(v.cwe, "CWE-693");
    }

    #[test]
    fn test_ws_masked_frame_unmask_and_inspection() {
        let msg = b"{\"action\":\"update\",\"role\":\"admin\"}";
        let mask = [0x37u8, 0xFA, 0x21, 0x3D];
        let mut wire = vec![0x81u8, 0x80u8 | (msg.len() as u8)];
        wire.extend_from_slice(&mask);
        for (i, b) in msg.iter().enumerate() {
            wire.push(b ^ mask[i % 4]);
        }

        let mut cursor = Cursor::new(wire);
        let frame = read_ws_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(frame.opcode, 1);
        let text = std::str::from_utf8(&frame.payload).unwrap();
        assert_eq!(text, "{\"action\":\"update\",\"role\":\"admin\"}");

        let imm = vec!["role".to_string()];
        let v =
            inspect_ws_text_frame(text, &imm).expect("mass assignment in WS frame must be blocked");
        assert_eq!(v.cwe, "CWE-915");
    }
}
