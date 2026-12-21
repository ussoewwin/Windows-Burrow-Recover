//! Pure-Rust BitLocker detection and decryption backend (`Sync`):
//!   - SHA-256 (FIPS 180-4)
//!   - BitLocker key stretching (1,048,576 SHA-256 rounds)
//!   - AES-128 & AES-256 block encrypt/decrypt
//!   - AES-CCM-256 authenticated decrypt (VMK / FVEK key unwrapping)
//!   - AES-XTS-128 & AES-XTS-256 sector decryption
//!   - Recovery password parser (48 digits in 8 groups of 6, divisible by 11)
//!
//! URI syntax:
//!   `bitlocker://<path>?key=<48-digit-password>`

use crate::volume::Volume;

// ------------------------------------------------------------------ SHA-256

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    let mut w = [0u32; 64];
    for chunk in msg.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

pub fn stretch_key(password_key: &[u8; 16], salt: &[u8; 16]) -> [u8; 32] {
    let init_hash = sha256(&sha256(password_key));
    let mut state = [0u8; 88];
    state[32..64].copy_from_slice(&init_hash);
    state[64..80].copy_from_slice(salt);
    for i in 0u64..1_048_576 {
        state[80..88].copy_from_slice(&i.to_le_bytes());
        let next = sha256(&state);
        state[0..32].copy_from_slice(&next);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&state[0..32]);
    out
}

// ------------------------------------------------------------------ AES-128 / AES-256

const SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

const INV_SBOX: [u8; 256] = [
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d,
];

const RCON: [u8; 11] = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[inline]
fn xtime(a: u8) -> u8 {
    (a << 1) ^ (((a >> 7) & 1) * 0x1b)
}

#[inline]
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

#[derive(Clone)]
pub struct Aes {
    rounds: usize,
    rk: [[u8; 16]; 15],
}

impl Aes {
    pub fn new(key: &[u8]) -> Self {
        let nk = key.len() / 4; // 4 for AES-128, 8 for AES-256
        let nr = nk + 6;
        let mut w = vec![[0u8; 4]; 4 * (nr + 1)];
        for i in 0..nk {
            w[i] = [key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]];
        }
        for i in nk..w.len() {
            let mut t = w[i - 1];
            if i % nk == 0 {
                t = [SBOX[t[1] as usize] ^ RCON[i / nk], SBOX[t[2] as usize], SBOX[t[3] as usize], SBOX[t[0] as usize]];
            } else if nk > 6 && i % nk == 4 {
                t = [SBOX[t[0] as usize], SBOX[t[1] as usize], SBOX[t[2] as usize], SBOX[t[3] as usize]];
            }
            for j in 0..4 {
                w[i][j] = w[i - nk][j] ^ t[j];
            }
        }
        let mut rk = [[0u8; 16]; 15];
        for r in 0..=nr {
            for c in 0..4 {
                rk[r][c * 4..c * 4 + 4].copy_from_slice(&w[r * 4 + c]);
            }
        }
        Aes { rounds: nr, rk }
    }

    pub fn encrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        let mut s = block;
        for i in 0..16 {
            s[i] ^= self.rk[0][i];
        }
        for r in 1..self.rounds {
            for b in &mut s {
                *b = SBOX[*b as usize];
            }
            s = [
                s[0], s[5], s[10], s[15],
                s[4], s[9], s[14], s[3],
                s[8], s[13], s[2], s[7],
                s[12], s[1], s[6], s[11],
            ];
            for c in 0..4 {
                let o = c * 4;
                let (a0, a1, a2, a3) = (s[o], s[o + 1], s[o + 2], s[o + 3]);
                let t = a0 ^ a1 ^ a2 ^ a3;
                s[o] ^= t ^ xtime(a0 ^ a1);
                s[o + 1] ^= t ^ xtime(a1 ^ a2);
                s[o + 2] ^= t ^ xtime(a2 ^ a3);
                s[o + 3] ^= t ^ xtime(a3 ^ a0);
            }
            for i in 0..16 {
                s[i] ^= self.rk[r][i];
            }
        }
        for b in &mut s {
            *b = SBOX[*b as usize];
        }
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ];
        for i in 0..16 {
            s[i] ^= self.rk[self.rounds][i];
        }
        s
    }

    pub fn decrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        let mut s = block;
        for i in 0..16 {
            s[i] ^= self.rk[self.rounds][i];
        }
        for r in (1..self.rounds).rev() {
            s = [
                s[0], s[13], s[10], s[7],
                s[4], s[1], s[14], s[11],
                s[8], s[5], s[2], s[15],
                s[12], s[9], s[6], s[3],
            ];
            for b in &mut s {
                *b = INV_SBOX[*b as usize];
            }
            for i in 0..16 {
                s[i] ^= self.rk[r][i];
            }
            for c in 0..4 {
                let o = c * 4;
                let (a0, a1, a2, a3) = (s[o], s[o + 1], s[o + 2], s[o + 3]);
                s[o] = gmul(a0, 0x0e) ^ gmul(a1, 0x0b) ^ gmul(a2, 0x0d) ^ gmul(a3, 0x09);
                s[o + 1] = gmul(a0, 0x09) ^ gmul(a1, 0x0e) ^ gmul(a2, 0x0b) ^ gmul(a3, 0x0d);
                s[o + 2] = gmul(a0, 0x0d) ^ gmul(a1, 0x09) ^ gmul(a2, 0x0e) ^ gmul(a3, 0x0b);
                s[o + 3] = gmul(a0, 0x0b) ^ gmul(a1, 0x0d) ^ gmul(a2, 0x09) ^ gmul(a3, 0x0e);
            }
        }
        s = [
            s[0], s[13], s[10], s[7],
            s[4], s[1], s[14], s[11],
            s[8], s[5], s[2], s[15],
            s[12], s[9], s[6], s[3],
        ];
        for b in &mut s {
            *b = INV_SBOX[*b as usize];
        }
        for i in 0..16 {
            s[i] ^= self.rk[0][i];
        }
        s
    }
}

/// BitLocker AES-CCM-256 decrypt (nonce=12 B, mac=16 B, L=3, M=16).
pub fn aes_ccm_decrypt(key: &[u8; 32], nonce: &[u8; 12], mac: &[u8; 16], ct: &[u8]) -> Option<Vec<u8>> {
    let aes = Aes::new(key);
    let make_ctr = |i: u32| -> [u8; 16] {
        let mut blk = [0u8; 16];
        blk[0] = 0x02; // L - 1 = 2
        blk[1..13].copy_from_slice(nonce);
        blk[13] = ((i >> 16) & 0xFF) as u8;
        blk[14] = ((i >> 8) & 0xFF) as u8;
        blk[15] = (i & 0xFF) as u8;
        blk
    };
    let s0 = aes.encrypt_block(make_ctr(0));
    let mut pt = vec![0u8; ct.len()];
    for (ci, chunk) in ct.chunks(16).enumerate() {
        let s = aes.encrypt_block(make_ctr((ci + 1) as u32));
        for (j, &b) in chunk.iter().enumerate() {
            pt[ci * 16 + j] = b ^ s[j];
        }
    }
    // Verify CBC-MAC (no AAD: flags = (M-2)/2 << 3 | (L-1) = 0x3A).
    let mut b0 = [0u8; 16];
    b0[0] = 0x3A;
    b0[1..13].copy_from_slice(nonce);
    let plen = pt.len() as u32;
    b0[13] = ((plen >> 16) & 0xFF) as u8;
    b0[14] = ((plen >> 8) & 0xFF) as u8;
    b0[15] = (plen & 0xFF) as u8;
    let mut x = aes.encrypt_block(b0);
    for chunk in pt.chunks(16) {
        for (j, &b) in chunk.iter().enumerate() {
            x[j] ^= b;
        }
        x = aes.encrypt_block(x);
    }
    for i in 0..16 {
        if (x[i] ^ s0[i]) != mac[i] {
            return None;
        }
    }
    Some(pt)
}

/// Decrypt a single sector using AES-XTS-128 or AES-XTS-256.
pub fn aes_xts_decrypt_sector(k1: &Aes, k2: &Aes, sector_byte_offset: u64, buf: &mut [u8]) {
    let mut tweak_in = [0u8; 16];
    tweak_in[0..8].copy_from_slice(&sector_byte_offset.to_le_bytes());
    let mut tweak = k2.encrypt_block(tweak_in);
    for chunk in buf.chunks_exact_mut(16) {
        let mut blk = [0u8; 16];
        for i in 0..16 {
            blk[i] = chunk[i] ^ tweak[i];
        }
        let dec = k1.decrypt_block(blk);
        for i in 0..16 {
            chunk[i] = dec[i] ^ tweak[i];
        }
        // GF(2^128) multiply by x
        let mut carry = 0u8;
        for b in &mut tweak {
            let next_carry = (*b >> 7) & 1;
            *b = (*b << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 {
            tweak[0] ^= 0x87;
        }
    }
}

/// Decrypt a single sector using AES-CBC with ESSIV-like IV (BitLocker AES-CBC).
pub fn aes_cbc_decrypt_sector(k1: &Aes, sector_byte_offset: u64, buf: &mut [u8]) {
    let mut iv_in = [0u8; 16];
    iv_in[0..8].copy_from_slice(&sector_byte_offset.to_le_bytes());
    let mut prev = k1.encrypt_block(iv_in);
    for chunk in buf.chunks_exact_mut(16) {
        let mut ct = [0u8; 16];
        ct.copy_from_slice(chunk);
        let dec = k1.decrypt_block(ct);
        for i in 0..16 {
            chunk[i] = dec[i] ^ prev[i];
        }
        prev = ct;
    }
}

// ------------------------------------------------------------------ BitLocker parser & volume

#[derive(Clone, Debug)]
pub struct BitLockerInfo {
    pub guid: [u8; 16],
    pub alg: u16,
    pub alg_name: &'static str,
    pub metadata_offset: u64,
    pub volume_size: u64,
    pub has_recovery_pw: bool,
}

/// Parse a 48-digit BitLocker recovery password (8 groups of 6 digits, each divisible by 11).
pub fn parse_recovery_password(pw: &str) -> Result<[u8; 16], String> {
    let digits: String = pw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() != 48 {
        return Err(crate::i18n::tr("ErrBitLockerKey").to_string());
    }
    let mut out = [0u8; 16];
    for i in 0..8 {
        let g = digits[i * 6..(i + 1) * 6]
            .parse::<u32>()
            .map_err(|_| crate::i18n::tr("ErrBitLockerKey").to_string())?;
        if g % 11 != 0 || g / 11 > 0xFFFF {
            return Err(crate::i18n::tr("ErrBitLockerKey").to_string());
        }
        let w = (g / 11) as u16;
        out[i * 2..i * 2 + 2].copy_from_slice(&w.to_le_bytes());
    }
    Ok(out)
}

fn alg_name(alg: u16) -> &'static str {
    match alg {
        0x8000 | 0x8002 => "AES-CBC-128",
        0x8001 | 0x8003 => "AES-CBC-256",
        0x8004 => "AES-XTS-128",
        0x8005 => "AES-XTS-256",
        _ => "Unknown",
    }
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([
        b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7],
    ])
}

pub fn detect_info(vol: &Volume) -> Option<BitLockerInfo> {
    let mut bs = [0u8; 512];
    if vol.read_at(0, &mut bs).ok()? < 512 {
        return None;
    }
    if &bs[3..11] != b"-FVE-FS-" {
        return None;
    }
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&bs[0xA0..0xB0]);
    let metadata_offset = le64(&bs, 0xB0);
    let mut hdr = vec![0u8; 64 * 1024];
    let n = vol.read_at(metadata_offset, &mut hdr).ok()?;
    if n < 112 || &hdr[0..8] != b"-FVE-FS-" {
        return None;
    }
    let meta_size = le32(&hdr, 64) as usize;
    let volume_size = le64(&hdr, 80);
    let mut pos = 112usize;
    let end = meta_size.min(n);
    let mut alg = 0u16;
    let mut has_recovery_pw = false;
    while pos + 8 <= end {
        let esz = le16(&hdr, pos) as usize;
        let etype = le16(&hdr, pos + 2);
        let vtype = le16(&hdr, pos + 4);
        if esz < 8 || pos + esz > end {
            break;
        }
        if etype == 0x0003 && vtype == 0x0005 && esz >= 12 {
            alg = le16(&hdr, pos + 8);
        }
        if etype == 0x0002 && esz >= 28 {
            let prot = le16(&hdr, pos + 24);
            if prot == 0x0800 {
                has_recovery_pw = true;
            }
        }
        pos += esz;
    }
    Some(BitLockerInfo {
        guid,
        alg,
        alg_name: alg_name(alg),
        metadata_offset,
        volume_size,
        has_recovery_pw,
    })
}

pub struct BitLockerVolume {
    inner: Volume,
    volume_size: u64,
    sector_size: u64,
    alg: u16,
    k1: Aes,
    k2: Option<Aes>,
}

impl BitLockerVolume {
    pub fn open(uri: &str) -> Result<Self, String> {
        let rest = uri
            .strip_prefix("bitlocker://")
            .ok_or_else(|| crate::i18n::tr("ErrBitLockerKey").to_string())?;
        let (path_part, query) = rest
            .split_once('?')
            .ok_or_else(|| crate::i18n::tr("ErrBitLockerKey").to_string())?;
        let mut pw = String::new();
        for kv in query.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                if k == "key" {
                    pw = v.to_string();
                }
            }
        }
        let intermediate = parse_recovery_password(&pw)?;
        let inner = Volume::open(path_part)?;
        let info = detect_info(&inner)
            .ok_or_else(|| crate::i18n::tr("ErrBitLockerLocked").to_string())?;
        let mut meta = vec![0u8; 64 * 1024];
        let n = inner
            .read_at(info.metadata_offset, &mut meta)
            .map_err(|e| e.to_string())?;
        let meta = &meta[..n];
        if meta.len() < 112 {
            return Err(crate::i18n::tr("ErrBitLockerLocked").to_string());
        }
        let end = (le32(meta, 64) as usize).min(meta.len());

        // Scan FVE metadata entries for stretched recovery-password VMK and FVEK.
        let mut vmk: Option<[u8; 32]> = None;
        let mut fvek_ct: Option<([u8; 12], [u8; 16], Vec<u8>)> = None;
        let mut pos = 112usize;
        while pos + 8 <= end {
            let esz = le16(meta, pos) as usize;
            let etype = le16(meta, pos + 2);
            let vtype = le16(meta, pos + 4);
            if esz < 8 || pos + esz > end {
                break;
            }
            let body = &meta[pos + 8..pos + esz];
            if etype == 0x0002 && body.len() >= 28 {
                let prot = le16(body, 16);
                if prot == 0x0800 {
                    // Locate nested stretch-key (salt) + AES-CCM blob inside VMK entry.
                    let mut sp = 20usize;
                    let mut salt: Option<[u8; 16]> = None;
                    let mut ccm: Option<([u8; 12], [u8; 16], Vec<u8>)> = None;
                    while sp + 8 <= body.len() {
                        let ssz = le16(body, sp) as usize;
                        let svt = le16(body, sp + 4);
                        if ssz < 8 || sp + ssz > body.len() {
                            break;
                        }
                        let sb = &body[sp + 8..sp + ssz];
                        if svt == 0x0003 && sb.len() >= 20 {
                            let mut s = [0u8; 16];
                            s.copy_from_slice(&sb[4..20]);
                            salt = Some(s);
                        } else if svt == 0x0005 && sb.len() > 28 {
                            let mut nonce = [0u8; 12];
                            let mut mac = [0u8; 16];
                            nonce.copy_from_slice(&sb[0..12]);
                            mac.copy_from_slice(&sb[12..28]);
                            ccm = Some((nonce, mac, sb[28..].to_vec()));
                        }
                        sp += ssz;
                    }
                    if let (Some(salt), Some((nonce, mac, ct))) = (salt, ccm) {
                        let sk = stretch_key(&intermediate, &salt);
                        if let Some(pt) = aes_ccm_decrypt(&sk, &nonce, &mac, &ct) {
                            if pt.len() >= 44 {
                                let mut k = [0u8; 32];
                                k.copy_from_slice(&pt[12..44]);
                                vmk = Some(k);
                            }
                        }
                    }
                }
            } else if etype == 0x0003 && vtype == 0x0005 && body.len() > 28 {
                let mut nonce = [0u8; 12];
                let mut mac = [0u8; 16];
                nonce.copy_from_slice(&body[0..12]);
                mac.copy_from_slice(&body[12..28]);
                fvek_ct = Some((nonce, mac, body[28..].to_vec()));
            }
            pos += esz;
        }
        let vmk = vmk.ok_or_else(|| crate::i18n::tr("ErrBitLockerKey").to_string())?;
        let (fn_, fm, fct) =
            fvek_ct.ok_or_else(|| crate::i18n::tr("ErrBitLockerLocked").to_string())?;
        let fvek_pt = aes_ccm_decrypt(&vmk, &fn_, &fm, &fct)
            .ok_or_else(|| crate::i18n::tr("ErrBitLockerKey").to_string())?;
        if fvek_pt.len() < 28 {
            return Err(crate::i18n::tr("ErrBitLockerKey").to_string());
        }
        let raw_key = &fvek_pt[12..];
        let (k1, k2) = match info.alg {
            0x8004 if raw_key.len() >= 32 => (Aes::new(&raw_key[0..16]), Some(Aes::new(&raw_key[16..32]))),
            0x8005 if raw_key.len() >= 64 => (Aes::new(&raw_key[0..32]), Some(Aes::new(&raw_key[32..64]))),
            0x8000 | 0x8002 if raw_key.len() >= 16 => (Aes::new(&raw_key[0..16]), None),
            0x8001 | 0x8003 if raw_key.len() >= 32 => (Aes::new(&raw_key[0..32]), None),
            _ => return Err(crate::i18n::tr("ErrBitLockerLocked").to_string()),
        };
        let vol_sz = if info.volume_size > 0 {
            info.volume_size
        } else {
            inner.total_length().unwrap_or(0)
        };
        Ok(BitLockerVolume {
            inner,
            volume_size: vol_sz,
            sector_size: 512,
            alg: info.alg,
            k1,
            k2,
        })
    }

    pub fn size(&self) -> u64 {
        self.volume_size
    }

    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() || offset >= self.volume_size {
            return Ok(0);
        }
        let ss = self.sector_size;
        let start = offset - (offset % ss);
        let end = offset.saturating_add(buf.len() as u64).min(self.volume_size);
        let end_aligned = ((end + ss - 1) / ss) * ss;
        let mut tmp = vec![0u8; (end_aligned - start) as usize];
        let mut got = 0usize;
        while got < tmp.len() {
            let n = self.inner.read_at(start + got as u64, &mut tmp[got..])?;
            if n == 0 {
                break;
            }
            got += n;
        }
        let usable = (got / ss as usize) * ss as usize;
        for s_off in (0..usable).step_by(ss as usize) {
            let sec_byte = start + s_off as u64;
            let slice = &mut tmp[s_off..s_off + ss as usize];
            match self.k2.as_ref() {
                Some(k2) if matches!(self.alg, 0x8004 | 0x8005) => {
                    aes_xts_decrypt_sector(&self.k1, k2, sec_byte, slice);
                }
                _ => {
                    aes_cbc_decrypt_sector(&self.k1, sec_byte, slice);
                }
            }
        }
        let skip = (offset - start) as usize;
        if skip >= got {
            return Ok(0);
        }
        let n = (got - skip).min(buf.len()).min((self.volume_size - offset) as usize);
        buf[..n].copy_from_slice(&tmp[skip..skip + n]);
        Ok(n)
    }
}
