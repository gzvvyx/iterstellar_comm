// src/enip.rs
// EtherNet/IP Encapsulation Layer  (TCP port 44818)
//
// Header — 24 bytes, all little-endian:
//   0-1   Command
//   2-3   Length (byte count of data section)
//   4-7   Session Handle
//   8-11  Status (0 = success)
//  12-19  Sender Context (8 bytes, opaque)
//  20-23  Options

pub const ENIP_PORT: u16 = 44818;
pub const HEADER_LEN: usize = 24;

/// EtherNet/IP command codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    RegisterSession,   // 0x0065
    UnRegisterSession, // 0x0066
    SendRRData,        // 0x006F  — unconnected messaging
    SendUnitData,      // 0x0070  — connected messaging  ← what ARES uses
    Other(u16),
}

impl From<u16> for Command {
    fn from(v: u16) -> Self {
        match v {
            0x0065 => Command::RegisterSession,
            0x0066 => Command::UnRegisterSession,
            0x006F => Command::SendRRData,
            0x0070 => Command::SendUnitData,
            x => Command::Other(x),
        }
    }
}

impl std::fmt::Display for Command {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Command::RegisterSession => write!(f, "RegisterSession"),
            Command::UnRegisterSession => write!(f, "UnRegisterSession"),
            Command::SendRRData => write!(f, "SendRRData"),
            Command::SendUnitData => write!(f, "SendUnitData"),
            Command::Other(x) => write!(f, "0x{:04X}", x),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Header {
    pub command: Command,
    pub length: u16,
    pub session_handle: u32,
    pub status: u32,
    pub sender_context: [u8; 8],
    pub options: u32,
}

#[derive(Debug)]
pub enum Error {
    TooShort,
    DataTruncated,
}

impl Header {
    /// Parse header + extract data slice.
    pub fn parse(buf: &[u8]) -> Result<(Self, &[u8]), Error> {
        if buf.len() < HEADER_LEN {
            return Err(Error::TooShort);
        }
        let command = Command::from(u16::from_le_bytes([buf[0], buf[1]]));
        let length = u16::from_le_bytes([buf[2], buf[3]]);
        let session_handle = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let status = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let mut sender_context = [0u8; 8];
        sender_context.copy_from_slice(&buf[12..20]);
        let options = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);

        let needed = HEADER_LEN + length as usize;
        if buf.len() < needed {
            return Err(Error::DataTruncated);
        }

        let data = &buf[HEADER_LEN..needed];
        Ok((
            Header {
                command,
                length,
                session_handle,
                status,
                sender_context,
                options,
            },
            data,
        ))
    }

    /// Build a RegisterSession request (sent by ARES to initiate a session).
    pub fn register_session_request() -> Vec<u8> {
        Self::register_session_inner(0)
    }

    /// Build a RegisterSession response (sent by Rotator back to ARES).
    pub fn register_session_response(session: u32) -> Vec<u8> {
        Self::register_session_inner(session)
    }

    fn register_session_inner(session: u32) -> Vec<u8> {
        let mut v = Vec::with_capacity(28);
        v.extend_from_slice(&0x0065u16.to_le_bytes()); // command
        v.extend_from_slice(&4u16.to_le_bytes()); // length = 4 (protocol ver + options)
        v.extend_from_slice(&session.to_le_bytes()); // session handle
        v.extend_from_slice(&0u32.to_le_bytes()); // status
        v.extend_from_slice(&[0u8; 8]); // sender context
        v.extend_from_slice(&0u32.to_le_bytes()); // options
        v.extend_from_slice(&1u16.to_le_bytes()); // protocol version = 1
        v.extend_from_slice(&0u16.to_le_bytes()); // options flags
        v
    }
}

// ── CPF (Common Packet Format) ────────────────────────────────────────────────
//
// Inside SendUnitData / SendRRData data section:
//   0-3   Interface Handle  (u32 LE, usually 0)
//   4-5   Timeout           (u16 LE)
//   6-7   Item count        (u16 LE)
//   [items: type(2) + len(2) + data(len)]

/// CPF item type codes seen in this capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemType {
    ConnectedAddress, // 0x00A1 — 4-byte connection ID
    ConnectedData,    // 0x00B1 — seq_counter(2) + CIP
    UnconnectedData,  // 0x00B2 — raw CIP
    NullAddress,      // 0x0000
    Other(u16),
}

impl From<u16> for ItemType {
    fn from(v: u16) -> Self {
        match v {
            0x0000 => ItemType::NullAddress,
            0x00A1 => ItemType::ConnectedAddress,
            0x00B1 => ItemType::ConnectedData,
            0x00B2 => ItemType::UnconnectedData,
            x => ItemType::Other(x),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CpfItem<'a> {
    pub item_type: ItemType,
    pub data: &'a [u8],
}

/// Parse CPF item list from the EtherNet/IP data section.
pub fn parse_cpf(data: &[u8]) -> Option<Vec<CpfItem<'_>>> {
    if data.len() < 8 {
        return None;
    }
    let item_count = u16::from_le_bytes([data[6], data[7]]) as usize;
    let mut pos = 8;
    let mut items = Vec::with_capacity(item_count);
    for _ in 0..item_count {
        if pos + 4 > data.len() {
            return None;
        }
        let type_id = u16::from_le_bytes([data[pos], data[pos + 1]]);
        let length = u16::from_le_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + length > data.len() {
            return None;
        }
        items.push(CpfItem {
            item_type: ItemType::from(type_id),
            data: &data[pos..pos + length],
        });
        pos += length;
    }
    Some(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_register_session() {
        let raw = Header::register_session_request();
        let (hdr, data) = Header::parse(&raw).unwrap();
        assert_eq!(hdr.command, Command::RegisterSession);
        assert_eq!(hdr.session_handle, 0);
        assert_eq!(data, &[0x01, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn session_response_patches_handle() {
        let raw = Header::register_session_response(0xDEADBEEF);
        let (hdr, _) = Header::parse(&raw).unwrap();
        assert_eq!(hdr.session_handle, 0xDEADBEEF);
    }

    #[test]
    fn parse_cpf_two_items() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0u32.to_le_bytes()); // iface handle
        buf.extend_from_slice(&0u16.to_le_bytes()); // timeout
        buf.extend_from_slice(&2u16.to_le_bytes()); // 2 items
        // ConnectedAddress, 4 bytes
        buf.extend_from_slice(&0x00A1u16.to_le_bytes());
        buf.extend_from_slice(&4u16.to_le_bytes());
        buf.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        // ConnectedData, 6 bytes
        buf.extend_from_slice(&0x00B1u16.to_le_bytes());
        buf.extend_from_slice(&6u16.to_le_bytes());
        buf.extend_from_slice(&[0x00, 0x01, 0xAA, 0xBB, 0xCC, 0xDD]);
        let items = parse_cpf(&buf).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].item_type, ItemType::ConnectedAddress);
        assert_eq!(items[1].item_type, ItemType::ConnectedData);
        assert_eq!(items[1].data, &[0x00, 0x01, 0xAA, 0xBB, 0xCC, 0xDD]);
    }
}
