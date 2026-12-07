//! gRPC framing, protobuf string extraction and the bounded inflater.
#![no_main]

use friendorfoe::grpc_ws::{
    decompress_grpc_message, extract_protobuf_strings, inflate_raw, inspect_grpc_payload,
};
use libfuzzer_sys::fuzz_target;

const MAX_OUT: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    let _ = inspect_grpc_payload("application/grpc", data);
    let _ = inspect_grpc_payload("application/grpc-web+proto", data);

    let mut strings = Vec::new();
    extract_protobuf_strings(data, 0, &mut strings);

    if let Some(out) = inflate_raw(data, MAX_OUT) {
        assert!(out.len() <= MAX_OUT, "inflater exceeded its output bound");
    }
    if let Some(out) = decompress_grpc_message(data, MAX_OUT) {
        assert!(out.len() <= MAX_OUT, "decompressor exceeded its output bound");
    }
});
