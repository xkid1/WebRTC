use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes128, Block};
use zeroize::Zeroize;

/// XOR `data` with the AES-128 counter-mode keystream starting at `iv`.
pub fn aes_cm_keystream_xor(cipher: &Aes128, iv: &[u8; 16], data: &mut [u8]) {
    let mut ctr = u128::from_be_bytes(*iv);
    // One buffer reused per block and wiped at the end: keystream is key
    // material during key derivation and must not linger on the stack.
    let mut block = Block::default();
    for chunk in data.chunks_mut(16) {
        block.copy_from_slice(&ctr.to_be_bytes());
        cipher.encrypt_block(&mut block);
        for (d, k) in chunk.iter_mut().zip(block.iter()) {
            *d ^= k;
        }
        ctr = ctr.wrapping_add(1);
    }
    block.as_mut_slice().zeroize();
}

/// RFC 3711 §4.3.1 key derivation with key_derivation_rate = 0.
pub fn derive(master_key: &[u8; 16], master_salt: &[u8; 14], label: u8, out_len: usize) -> Vec<u8> {
    let cipher = Aes128::new(master_key.into());
    let mut iv = [0u8; 16];
    iv[..14].copy_from_slice(master_salt);
    iv[7] ^= label;
    let mut out = vec![0u8; out_len];
    aes_cm_keystream_xor(&cipher, &iv, &mut out);
    out
}

pub(crate) mod label {
    pub const RTP_ENCRYPTION: u8 = 0x00;
    pub const RTP_AUTH: u8 = 0x01;
    pub const RTP_SALT: u8 = 0x02;
    pub const RTCP_ENCRYPTION: u8 = 0x03;
    pub const RTCP_AUTH: u8 = 0x04;
    pub const RTCP_SALT: u8 = 0x05;
}
