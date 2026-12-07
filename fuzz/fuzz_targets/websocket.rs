//! WebSocket frame reader and message inspector over an arbitrary byte stream.
#![no_main]

use friendorfoe::grpc_ws::{inspect_ws_text_frame, read_ws_frame, WsMessageInspector};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let immutable = vec!["role".to_string(), "is_admin".to_string()];
    let mut reader = data;
    let mut inspector = WsMessageInspector::new();
    // Bounded: every frame consumes at least two bytes.
    while let Ok(Some(frame)) = read_ws_frame(&mut reader) {
        let _ = inspector.inspect_frame(&frame, &immutable);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = inspect_ws_text_frame(text, &immutable);
    }
});
