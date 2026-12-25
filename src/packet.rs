use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub struct ParsedPacket {
    pub is_v6: bool,
    pub is_tcp: bool,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload_offset: usize,
    pub payload_len: usize,
}

pub fn parse_ip_packet(buf: &[u8]) -> Option<ParsedPacket> {
    if buf.is_empty() {
        return None;
    }
    let version = buf[0] >> 4;
    if version == 4 {
        parse_ipv4(buf)
    } else if version == 6 {
        parse_ipv6(buf)
    } else {
        None
    }
}

fn parse_ipv4(buf: &[u8]) -> Option<ParsedPacket> {
    if buf.len() < 20 {
        return None;
    }
    let ihl = ((buf[0] & 0x0f) as usize) * 4;
    if ihl < 20 || buf.len() < ihl {
        return None;
    }
    let total_len = (u16::from_be_bytes([buf[2], buf[3]]) as usize).min(buf.len());
    if total_len < ihl {
        return None;
    }
    let proto = buf[9];
    let src_ip = IpAddr::V4(Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]));
    parse_l4(buf, ihl, total_len, proto, false, src_ip, dst_ip)
}

fn parse_ipv6(buf: &[u8]) -> Option<ParsedPacket> {
    if buf.len() < 40 {
        return None;
    }
    let payload_len = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let total_len = (40 + payload_len).min(buf.len());
    let mut next_hdr = buf[6];
    let mut offset = 40usize;
    for _ in 0..8 {
        match next_hdr {
            0 | 43 | 60 => {
                if offset + 2 > total_len {
                    return None;
                }
                next_hdr = buf[offset];
                let hdr_len = (buf[offset + 1] as usize + 1) * 8;
                offset = offset.checked_add(hdr_len)?;
                if offset > total_len {
                    return None;
                }
            }
            44 => {
                if offset + 8 > total_len {
                    return None;
                }
                next_hdr = buf[offset];
                offset += 8;
            }
            _ => break,
        }
    }
    let mut s = [0u8; 16];
    let mut d = [0u8; 16];
    s.copy_from_slice(&buf[8..24]);
    d.copy_from_slice(&buf[24..40]);
    let src_ip = IpAddr::V6(Ipv6Addr::from(s));
    let dst_ip = IpAddr::V6(Ipv6Addr::from(d));
    parse_l4(buf, offset, total_len, next_hdr, true, src_ip, dst_ip)
}

fn parse_l4(
    buf: &[u8],
    l4_offset: usize,
    total_len: usize,
    proto: u8,
    is_v6: bool,
    src_ip: IpAddr,
    dst_ip: IpAddr,
) -> Option<ParsedPacket> {
    if total_len < l4_offset + 4 {
        return None;
    }
    let src_port = u16::from_be_bytes([buf[l4_offset], buf[l4_offset + 1]]);
    let dst_port = u16::from_be_bytes([buf[l4_offset + 2], buf[l4_offset + 3]]);
    match proto {
        6 => {
            if total_len < l4_offset + 20 {
                return None;
            }
            let tcp_hdr_len = ((buf[l4_offset + 12] >> 4) as usize) * 4;
            if tcp_hdr_len < 20 || l4_offset + tcp_hdr_len > total_len {
                return None;
            }
            let payload_offset = l4_offset + tcp_hdr_len;
            Some(ParsedPacket {
                is_v6,
                is_tcp: true,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                payload_offset,
                payload_len: total_len - payload_offset,
            })
        }
        17 => {
            if total_len < l4_offset + 8 {
                return None;
            }
            let udp_len = u16::from_be_bytes([buf[l4_offset + 4], buf[l4_offset + 5]]) as usize;
            let payload_offset = l4_offset + 8;
            let payload_len = udp_len
                .saturating_sub(8)
                .min(total_len.saturating_sub(payload_offset));
            Some(ParsedPacket {
                is_v6,
                is_tcp: false,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                payload_offset,
                payload_len,
            })
        }
        _ => None,
    }
}

pub fn extract_tls_sni(payload: &[u8]) -> Option<String> {
    if payload.len() < 43 {
        return None;
    }
    if payload[0] != 0x16 || payload[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let end = (5 + rec_len).min(payload.len());
    if end < 43 || payload[5] != 0x01 {
        return None;
    }
    let mut pos = 5 + 4 + 2 + 32;
    if pos + 1 > end {
        return None;
    }
    let sid_len = payload[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > end {
        return None;
    }
    let cs_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > end {
        return None;
    }
    let comp_len = payload[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > end {
        return None;
    }
    let ext_total = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos.saturating_add(ext_total).min(end);
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let list_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
            let mut sp = pos + 2;
            let s_end = sp.saturating_add(list_len).min(pos + ext_len);
            while sp + 3 <= s_end {
                let name_type = payload[sp];
                let name_len = u16::from_be_bytes([payload[sp + 1], payload[sp + 2]]) as usize;
                sp += 3;
                if sp + name_len > s_end {
                    break;
                }
                if name_type == 0 && name_len > 0 && name_len <= 253 {
                    let raw = &payload[sp..sp + name_len];
                    if raw.iter().all(|b| b.is_ascii_graphic()) {
                        return Some(String::from_utf8_lossy(raw).to_ascii_lowercase());
                    }
                }
                sp += name_len;
            }
        }
        pos += ext_len;
    }
    None
}
