/// Decode URL-safe Base64 with optional trailing padding.
pub fn b64url_decode(input: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    let engine = if input.ends_with('=') {
        &base64::engine::general_purpose::URL_SAFE
    } else {
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
    };
    engine.decode(input).map_err(|e| e.to_string())
}
