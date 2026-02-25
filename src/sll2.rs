// src/sll2.rs
// Linux Cooked Capture v2  (pcap link-type 276)
//
// Header layout — 20 bytes, big-endian fields:
//   0-1   EtherType / protocol (>u16)
//   2-3   Reserved
//   4-7   Interface index      (>u32)
//   8-9   ARPHRD type          (>u16)
//  10     Packet type  (0=host 1=bcast 2=mcast 3=other-host 4=outgoing)
//  11     Link-layer address length (0..8)
// 12-19   Link-layer address   (padded to 8 bytes)

use std::fmt;

pub const HEADER_LEN: usize = 20;
pub const IPV4_ETHERTYPE: u16 = 0x0800;

#[derive(Debug)]
pub enum Sll2Error {
    TooShort { got: usize },
}
impl fmt::Display for Sll2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Sll2Error::TooShort { got } => write!(
                f,
                "SLL2 frame too short: {} bytes (need {})",
                got, HEADER_LEN
            ),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Sll2Header {
    pub protocol_type: u16,
    pub interface_index: u32,
    pub packet_type: u8,
}

impl Sll2Header {
    /// Parse SLL2 header, return (header, remaining bytes).
    pub fn parse(data: &[u8]) -> Result<(Self, &[u8]), Sll2Error> {
        if data.len() < HEADER_LEN {
            return Err(Sll2Error::TooShort { got: data.len() });
        }
        let protocol_type = u16::from_be_bytes([data[0], data[1]]);
        let interface_index = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        let packet_type = data[10];
        Ok((
            Sll2Header {
                protocol_type,
                interface_index,
                packet_type,
            },
            &data[HEADER_LEN..],
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_frame(proto: u16, iface: u32, pkt_type: u8) -> Vec<u8> {
        let mut v = vec![0u8; HEADER_LEN + 4];
        v[0..2].copy_from_slice(&proto.to_be_bytes());
        v[4..8].copy_from_slice(&iface.to_be_bytes());
        v[10] = pkt_type;
        v[11] = 6; // addr len
        v[HEADER_LEN..].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        v
    }

    #[test]
    fn parse_ipv4_host() {
        let frame = make_frame(IPV4_ETHERTYPE, 7, 0);
        let (hdr, payload) = Sll2Header::parse(&frame).unwrap();
        assert_eq!(hdr.protocol_type, IPV4_ETHERTYPE);
        assert_eq!(hdr.interface_index, 7);
        assert_eq!(hdr.packet_type, 0);
        assert_eq!(payload, &[0xDE, 0xAD, 0xBE, 0xEF]);
    }

    #[test]
    fn too_short() {
        assert!(Sll2Header::parse(&[0u8; 10]).is_err());
    }
}
