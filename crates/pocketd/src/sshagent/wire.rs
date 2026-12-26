/// `string` at `off` in an agent message: (bytes, next offset).
pub fn string(b: &[u8], off: usize) -> Option<(&[u8], usize)> {
    let len = u32::from_be_bytes(b.get(off..off + 4)?.try_into().ok()?) as usize;
    Some((b.get(off + 4..off + 4 + len)?, off + 4 + len))
}
