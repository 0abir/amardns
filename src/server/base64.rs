/// URL-safe Base64 decoder supporting both padded and unpadded input
pub fn b64url_decode(input: &str) -> Result<Vec<u8>, String> {
    let cap = (input.len() * 3) / 4;
    let mut out = Vec::with_capacity(cap);
    let mut buf = 0u32;
    let mut bits = 0;
    for c in input.chars() {
        if c == '=' || c.is_whitespace() {
            continue;
        }
        let val = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32 + 26,
            '0'..='9' => c as u32 - '0' as u32 + 52,
            '-' | '+' => 62,
            '_' | '/' => 63,
            _ => return Err(format!("Invalid base64 character: {}", c)),
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}
