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
    let raw_total = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let total_len = if raw_total == 0 {
        buf.len()
    } else {
        if raw_total < ihl || raw_total > buf.len() {
            return None;
        }
        raw_total
    };
    let frag = u16::from_be_bytes([buf[6], buf[7]]);
    if (frag & 0x1fff) != 0 {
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
    let total_len = if payload_len == 0 {
        buf.len()
    } else {
        let declared = 40usize.checked_add(payload_len)?;
        if declared > buf.len() {
            return None;
        }
        declared
    };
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
            51 => {
                if offset + 2 > total_len {
                    return None;
                }
                next_hdr = buf[offset];
                let hdr_len = (buf[offset + 1] as usize + 2) * 4;
                offset = offset.checked_add(hdr_len)?;
                if offset > total_len {
                    return None;
                }
            }
            44 => {
                if offset + 8 > total_len {
                    return None;
                }
                let frag = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]);
                if (frag >> 3) != 0 {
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
            if udp_len < 8 {
                return None;
            }
            let payload_offset = l4_offset + 8;
            let payload_len = (udp_len - 8).min(total_len.saturating_sub(payload_offset));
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

fn is_valid_sni_host(raw: &[u8]) -> bool {
    if raw.is_empty() || raw.len() > 253 {
        return false;
    }
    for label in raw.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label[0] == b'-' || label[label.len() - 1] == b'-' {
            return false;
        }
        if !label.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-') {
            return false;
        }
    }
    true
}

pub fn extract_tls_sni(payload: &[u8]) -> Option<String> {
    if payload.len() < 44 || payload[0] != 0x16 || payload[1] != 0x03 || payload[2] > 0x04 {
        return None;
    }
    let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let rec_end = (5usize.checked_add(rec_len)?).min(payload.len());
    if rec_end < 44 || payload[5] != 0x01 {
        return None;
    }
    let hs_len = ((payload[6] as usize) << 16)
        | ((payload[7] as usize) << 8)
        | (payload[8] as usize);
    let end = rec_end.min(9usize.checked_add(hs_len)?);
    if end < 44 || payload[9] != 0x03 {
        return None;
    }
    let mut pos = 5 + 4 + 2 + 32;
    if pos + 1 > end {
        return None;
    }
    let sid_len = payload[pos] as usize;
    if sid_len > 32 {
        return None;
    }
    pos = pos.checked_add(1 + sid_len)?;
    if pos + 2 > end {
        return None;
    }
    let cs_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    if cs_len < 2 || cs_len % 2 != 0 {
        return None;
    }
    pos = pos.checked_add(2 + cs_len)?;
    if pos + 1 > end {
        return None;
    }
    let comp_len = payload[pos] as usize;
    if comp_len == 0 {
        return None;
    }
    pos = pos.checked_add(1 + comp_len)?;
    if pos + 2 > end {
        return None;
    }
    let ext_total = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos.checked_add(ext_total)?;
    if ext_end > end {
        return None;
    }
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let list_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
            if list_len + 2 != ext_len {
                break;
            }
            let mut sp = pos + 2;
            let s_end = sp + list_len;
            while sp + 3 <= s_end {
                let name_type = payload[sp];
                let name_len = u16::from_be_bytes([payload[sp + 1], payload[sp + 2]]) as usize;
                sp += 3;
                if sp + name_len > s_end {
                    break;
                }
                if name_type == 0 && name_len > 0 && name_len <= 253 {
                    let raw = &payload[sp..sp + name_len];
                    if is_valid_sni_host(raw) {
                        return String::from_utf8(raw.to_vec())
                            .ok()
                            .map(|s| s.to_ascii_lowercase());
                    }
                }
                sp += name_len;
            }
        }
        pos += ext_len;
    }
    None
}
