//! SipHash-2-4，用于 journal 文件的带密钥哈希（key = file_id）。

#[inline]
fn rotl(x: u64, b: u32) -> u64 {
    x.rotate_left(b)
}

macro_rules! sipround {
    ($v0:ident, $v1:ident, $v2:ident, $v3:ident) => {
        $v0 = $v0.wrapping_add($v1);
        $v1 = rotl($v1, 13);
        $v1 ^= $v0;
        $v0 = rotl($v0, 32);
        $v2 = $v2.wrapping_add($v3);
        $v3 = rotl($v3, 16);
        $v3 ^= $v2;
        $v0 = $v0.wrapping_add($v3);
        $v3 = rotl($v3, 21);
        $v3 ^= $v0;
        $v2 = $v2.wrapping_add($v1);
        $v1 = rotl($v1, 17);
        $v1 ^= $v2;
        $v2 = rotl($v2, 32);
    };
}

pub fn siphash24(key: &[u8; 16], data: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes(key[0..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(key[8..16].try_into().unwrap());
    let mut v0 = 0x736f6d6570736575u64 ^ k0;
    let mut v1 = 0x646f72616e646f6du64 ^ k1;
    let mut v2 = 0x6c7967656e657261u64 ^ k0;
    let mut v3 = 0x7465646279746573u64 ^ k1;

    let len = data.len();
    let mut chunks = data.chunks_exact(8);
    for c in &mut chunks {
        let m = u64::from_le_bytes(c.try_into().unwrap());
        v3 ^= m;
        sipround!(v0, v1, v2, v3);
        sipround!(v0, v1, v2, v3);
        v0 ^= m;
    }
    let rem = chunks.remainder();
    let mut b: u64 = (len as u64) << 56;
    for (i, &byte) in rem.iter().enumerate() {
        b |= (byte as u64) << (8 * i);
    }
    v3 ^= b;
    sipround!(v0, v1, v2, v3);
    sipround!(v0, v1, v2, v3);
    v0 ^= b;
    v2 ^= 0xff;
    sipround!(v0, v1, v2, v3);
    sipround!(v0, v1, v2, v3);
    sipround!(v0, v1, v2, v3);
    sipround!(v0, v1, v2, v3);
    v0 ^ v1 ^ v2 ^ v3
}

/// Jenkins lookup3 hashlittle2 的 64 位组合（旧版无 KEYED_HASH 标志的文件使用）。
pub fn jenkins_hash64(data: &[u8]) -> u64 {
    let (b, c) = hashlittle2(data, 0, 0);
    ((c as u64) << 32) | b as u64
}

fn hashlittle2(k: &[u8], pc: u32, pb: u32) -> (u32, u32) {
    let len = k.len();
    let mut a: u32 = 0xdeadbeef_u32.wrapping_add(len as u32).wrapping_add(pc);
    let mut b: u32 = a;
    let mut c: u32 = a.wrapping_add(pb);

    macro_rules! mix {
        () => {
            a = a.wrapping_sub(c);
            a ^= c.rotate_left(4);
            c = c.wrapping_add(b);
            b = b.wrapping_sub(a);
            b ^= a.rotate_left(6);
            a = a.wrapping_add(c);
            c = c.wrapping_sub(b);
            c ^= b.rotate_left(8);
            b = b.wrapping_add(a);
            a = a.wrapping_sub(c);
            a ^= c.rotate_left(16);
            c = c.wrapping_add(b);
            b = b.wrapping_sub(a);
            b ^= a.rotate_left(19);
            a = a.wrapping_add(c);
            c = c.wrapping_sub(b);
            c ^= b.rotate_left(4);
            b = b.wrapping_add(a);
        };
    }
    macro_rules! fin {
        () => {
            c ^= b;
            c = c.wrapping_sub(b.rotate_left(14));
            a ^= c;
            a = a.wrapping_sub(c.rotate_left(11));
            b ^= a;
            b = b.wrapping_sub(a.rotate_left(25));
            c ^= b;
            c = c.wrapping_sub(b.rotate_left(16));
            a ^= c;
            a = a.wrapping_sub(c.rotate_left(4));
            b ^= a;
            b = b.wrapping_sub(a.rotate_left(14));
            c ^= b;
            c = c.wrapping_sub(b.rotate_left(24));
        };
    }

    let mut rest = k;
    while rest.len() > 12 {
        a = a.wrapping_add(u32::from_le_bytes(rest[0..4].try_into().unwrap()));
        b = b.wrapping_add(u32::from_le_bytes(rest[4..8].try_into().unwrap()));
        c = c.wrapping_add(u32::from_le_bytes(rest[8..12].try_into().unwrap()));
        mix!();
        rest = &rest[12..];
    }
    if rest.is_empty() {
        return (b, c);
    }
    let mut tail = [0u8; 12];
    tail[..rest.len()].copy_from_slice(rest);
    a = a.wrapping_add(u32::from_le_bytes(tail[0..4].try_into().unwrap()));
    b = b.wrapping_add(u32::from_le_bytes(tail[4..8].try_into().unwrap()));
    c = c.wrapping_add(u32::from_le_bytes(tail[8..12].try_into().unwrap()));
    fin!();
    (b, c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn siphash_reference_vector() {
        // SipHash-2-4 官方测试向量：key = 00..0f，输入 = 00..0e（15 字节）
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let data: Vec<u8> = (0..15u8).collect();
        assert_eq!(siphash24(&key, &data), 0xa129ca6149be45e5);
        assert_eq!(siphash24(&key, &[]), 0x726fdb47dd0e0e31);
    }
}
