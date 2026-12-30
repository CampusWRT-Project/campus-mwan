use aya_ebpf::{helpers::bpf_skb_load_bytes, programs::TcContext};
use mwan_common::Affinity4;

const ETH_HDR_LEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

#[inline(always)]
fn read_be16(buf: &[u8], off: usize) -> u16 {
    ((buf[off] as u16) << 8) | (buf[off + 1] as u16)
}

#[inline(always)]
fn read_be32(buf: &[u8], off: usize) -> u32 {
    ((buf[off] as u32) << 24)
        | ((buf[off + 1] as u32) << 16)
        | ((buf[off + 2] as u32) << 8)
        | (buf[off + 3] as u32)
}

#[inline(always)]
pub fn is_local_or_multicast(ip_host: u32) -> bool {
    let b0 = (ip_host >> 24) as u8;
    b0 == 0 || b0 == 127 || b0 >= 224 || ip_host == 0xFFFF_FFFF
}

#[inline(always)]
pub fn parse(ctx: &TcContext) -> Option<Affinity4> {
    let pkt_len = ctx.len() as u64;
    let data = ctx.data();
    let data_end = ctx.data_end();

    let (eth_proto, ver_ihl, frag_flags, proto, src_ip, dst_ip, fast_ports, have_fast_ports) =
        if data + 38 <= data_end {
            // Zero-copy direct packet access (99.9% of linear skbs): zero helper calls, zero memcpy
            let p = data as *const u8;
            // SAFETY: The data_end check covers offsets 0..=37. Byte loads require no alignment and no
            // helper moves the packet here.
            unsafe {
                (
                    u16::from_be_bytes([*p.add(12), *p.add(13)]),
                    *p.add(ETH_HDR_LEN),
                    u16::from_be_bytes([*p.add(ETH_HDR_LEN + 6), *p.add(ETH_HDR_LEN + 7)]),
                    *p.add(ETH_HDR_LEN + 9),
                    u32::from_be_bytes([
                        *p.add(ETH_HDR_LEN + 12),
                        *p.add(ETH_HDR_LEN + 13),
                        *p.add(ETH_HDR_LEN + 14),
                        *p.add(ETH_HDR_LEN + 15),
                    ]),
                    u32::from_be_bytes([
                        *p.add(ETH_HDR_LEN + 16),
                        *p.add(ETH_HDR_LEN + 17),
                        *p.add(ETH_HDR_LEN + 18),
                        *p.add(ETH_HDR_LEN + 19),
                    ]),
                    u32::from_be_bytes([*p.add(34), *p.add(35), *p.add(36), *p.add(37)]),
                    true,
                )
            }
        } else {
            let mut hdr = [0u8; 38];
            let loaded_l4 = if pkt_len >= 38 {
                // SAFETY: hdr holds 38 writable bytes. The skb helper checks packet bounds and errors
                // exit before parsing.
                if unsafe {
                    bpf_skb_load_bytes(ctx.skb.skb as *const _, 0, hdr.as_mut_ptr() as *mut _, 38)
                } < 0
                {
                    return None;
                }
                true
            } else {
                // SAFETY: The helper checks the skb and writes at most 34 of 38 bytes. The port bytes
                // are skipped on this path.
                if unsafe {
                    bpf_skb_load_bytes(ctx.skb.skb as *const _, 0, hdr.as_mut_ptr() as *mut _, 34)
                } < 0
                {
                    return None;
                }
                false
            };
            (
                read_be16(&hdr, 12),
                hdr[ETH_HDR_LEN],
                read_be16(&hdr, ETH_HDR_LEN + 6),
                hdr[ETH_HDR_LEN + 9],
                read_be32(&hdr, ETH_HDR_LEN + 12),
                read_be32(&hdr, ETH_HDR_LEN + 16),
                if loaded_l4 { read_be32(&hdr, 34) } else { 0 },
                loaded_l4,
            )
        };
    if eth_proto != ETH_P_IP {
        return None;
    }
    if (ver_ihl >> 4) != 4 {
        return None;
    }
    let ihl = ((ver_ihl & 0x0f) as usize) * 4;
    if ihl < 20 || ihl > 60 {
        return None;
    }

    let is_non_initial_frag = (frag_flags & 0x1fff) != 0;

    let mut valid = !is_non_initial_frag;
    let sport_dport: u32 = if !is_non_initial_frag && (proto == IPPROTO_TCP || proto == IPPROTO_UDP)
    {
        if have_fast_ports && ihl == 20 {
            fast_ports
        } else {
            let mut ports = [0u8; 4];
            let l4_off = (ETH_HDR_LEN + ihl) as u32;
            // SAFETY: ports has four writable bytes and the helper validates the variable skb offset
            // before copying.
            if unsafe {
                bpf_skb_load_bytes(
                    ctx.skb.skb as *const _,
                    l4_off,
                    ports.as_mut_ptr() as *mut _,
                    4,
                )
            } == 0
            {
                read_be32(&ports, 0)
            } else {
                valid = false;
                0
            }
        }
    } else {
        0
    };

    Some(Affinity4 {
        src: src_ip,
        dst: dst_ip,
        sport: (sport_dport >> 16) as u16,
        dport: sport_dport as u16,
        proto,
        mode: 0,
        family: 4,
        valid: valid as u8,
        policy_id: 0,
    })
}
