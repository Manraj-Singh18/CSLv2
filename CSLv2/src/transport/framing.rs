pub fn create_frame(input: &str) -> Vec<u8> {
    let payload = input.as_bytes();
    let payload_len = payload.len() as u32;
    let mut frame = Vec::new();
    frame.extend_from_slice(&payload_len.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}
