// src/cip.rs
// CIP (Common Industrial Protocol) decoder
//
// What ARES actually sends (from PCAP analysis):
//
//   Service 0x0A  MultipleServicePacket  — wraps sub-services
//   Service 0x4C  ReadTag                — read a named tag (EPATH symbolic)
//   Service 0x4D  WriteTag               — write a named tag
//   Service 0x01  GetAttributeAll        — identity probe
//
// Connected data (SendUnitData / CPF item 0x00B1):
//   bytes 0-1: sequence counter (u16 LE)
//   bytes 2+:  CIP message
//
// CIP message structure:
//   byte 0:   service code
//   byte 1:   path size in words
//   bytes 2+: EPATH (symbolic name segments)
//   bytes 2+path_bytes: application data
//
// EPATH symbolic segment (ASCII):
//   0x91  segment type
//   len   byte count
//   ...   ASCII characters
//   pad   0x00 if len is odd (to word-align)

use std::fmt;

// ── CIP data types ────────────────────────────────────────────────────────────

/// CIP elementary data type codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipType {
    Bool, // 0xC1
    Sint, // 0xC2
    Int,  // 0xC3
    Dint, // 0xC4
    Real, // 0xCA  ← float32, used for azimuth/elevation
    Other(u16),
}

impl From<u16> for CipType {
    fn from(v: u16) -> Self {
        match v {
            0x00C1 => CipType::Bool,
            0x00C2 => CipType::Sint,
            0x00C3 => CipType::Int,
            0x00C4 => CipType::Dint,
            0x00CA => CipType::Real,
            x => CipType::Other(x),
        }
    }
}

impl fmt::Display for CipType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CipType::Bool => write!(f, "BOOL"),
            CipType::Sint => write!(f, "SINT"),
            CipType::Int => write!(f, "INT"),
            CipType::Dint => write!(f, "DINT"),
            CipType::Real => write!(f, "REAL"),
            CipType::Other(x) => write!(f, "0x{:04X}", x),
        }
    }
}

// ── EPATH parsing ─────────────────────────────────────────────────────────────

/// Parse a symbolic EPATH and return the tag name (last symbolic segment).
/// ARES always uses a single 0x91 (symbolic ASCII) segment per sub-service.
pub fn parse_tag_name(path: &[u8]) -> Option<String> {
    let mut p = 0;
    while p < path.len() {
        match path[p] {
            0x20 | 0x24 | 0x30 => p += 2, // 8-bit logical: skip 2
            0x21 | 0x25 | 0x31 => p += 4, // 16-bit logical: skip 4
            0x91 => {
                // Symbolic ASCII segment
                if p + 1 >= path.len() {
                    return None;
                }
                let slen = path[p + 1] as usize;
                if p + 2 + slen > path.len() {
                    return None;
                }
                let name = std::str::from_utf8(&path[p + 2..p + 2 + slen]).ok()?;
                return Some(name.to_string());
            }
            _ => p += 2,
        }
    }
    None
}

// ── CIP messages ─────────────────────────────────────────────────────────────

/// A single ReadTag sub-request.
#[derive(Debug, Clone)]
pub struct ReadTag {
    pub tag_name: String,
    pub element_count: u16,
}

/// A single WriteTag sub-request.
#[derive(Debug, Clone)]
pub struct WriteTag {
    pub tag_name: String,
    pub data_type: CipType,
    pub count: u16,
    pub raw_value: Vec<u8>,
}

impl WriteTag {
    /// If the type is REAL (float32), decode and return the value.
    pub fn as_real(&self) -> Option<f32> {
        if self.data_type == CipType::Real && self.raw_value.len() >= 4 {
            Some(f32::from_le_bytes([
                self.raw_value[0],
                self.raw_value[1],
                self.raw_value[2],
                self.raw_value[3],
            ]))
        } else {
            None
        }
    }

    /// If the type is BOOL, decode and return.
    pub fn as_bool(&self) -> Option<bool> {
        if self.data_type == CipType::Bool && self.raw_value.len() >= 2 {
            Some(u16::from_le_bytes([self.raw_value[0], self.raw_value[1]]) != 0)
        } else {
            None
        }
    }
}

impl fmt::Display for WriteTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WRITE {:30}", self.tag_name)?;
        match self.data_type {
            CipType::Real => {
                if let Some(v) = self.as_real() {
                    write!(f, "= {:>10.4}  (REAL)", v)
                } else {
                    write!(f, "= {} {:?}", self.data_type, self.raw_value)
                }
            }
            CipType::Bool => {
                if let Some(v) = self.as_bool() {
                    write!(f, "= {:>10}  (BOOL)", v)
                } else {
                    write!(f, "= {} {:?}", self.data_type, self.raw_value)
                }
            }
            _ => write!(f, "= {} {:?}", self.data_type, self.raw_value),
        }
    }
}

/// High-level decoded CIP message variants.
#[derive(Debug, Clone)]
pub enum CipMessage {
    /// Position poll: ReadTag(ElePosition_OUT) + ReadTag(AziPosition_OUT)
    PollPosition,
    /// Arbitrary multi-read (motor status tags, stopped flags, etc.)
    MultiRead(Vec<String>),
    /// Single WriteTag
    WriteTag(WriteTag),
    /// Batch of WriteTags from a MultipleServicePacket
    MultiWrite(Vec<WriteTag>),
    /// GetAttributeAll identity probe
    GetAttributeAll,
    /// Something we decoded but didn't classify further
    Other { service: u8, description: String },
}

impl fmt::Display for CipMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CipMessage::PollPosition => {
                write!(f, "READ   ElePosition_OUT, AziPosition_OUT")
            }
            CipMessage::MultiRead(tags) => {
                write!(f, "READ   {}", tags.join(", "))
            }
            CipMessage::WriteTag(wt) => write!(f, "{}", wt),
            CipMessage::MultiWrite(wts) => {
                for wt in wts {
                    writeln!(f, "  {}", wt)?;
                }
                Ok(())
            }
            CipMessage::GetAttributeAll => write!(f, "GetAttributeAll (identity probe)"),
            CipMessage::Other {
                service,
                description,
            } => {
                write!(f, "SVC=0x{:02X}  {}", service, description)
            }
        }
    }
}

/// Parse a raw CIP payload (after the sequence counter has been stripped).
pub fn parse_cip(data: &[u8]) -> Option<CipMessage> {
    if data.is_empty() {
        return None;
    }
    let service = data[0];

    match service {
        // ── GetAttributeAll (0x01) ────────────────────────────────────────────
        0x01 => Some(CipMessage::GetAttributeAll),

        // ── MultipleServicePacket (0x0A) ──────────────────────────────────────
        0x0A => {
            let path_words = data.get(1).copied()? as usize;
            let app_data_start = 2 + path_words * 2;
            let app_data = data.get(app_data_start..)?;
            parse_multiple_service(app_data)
        }

        // ── Standalone WriteTag (0x4D) ────────────────────────────────────────
        0x4D => {
            let wt = parse_write_tag(data)?;
            Some(CipMessage::WriteTag(wt))
        }

        // ── Standalone ReadTag (0x4C) ─────────────────────────────────────────
        0x4C => {
            let path_words = data.get(1).copied()? as usize;
            let path = data.get(2..2 + path_words * 2)?;
            let tag = parse_tag_name(path).unwrap_or_else(|| "<?>".into());
            Some(CipMessage::MultiRead(vec![tag]))
        }

        other => Some(CipMessage::Other {
            service: other,
            description: String::new(),
        }),
    }
}

/// Decode the MultipleServicePacket application data.
fn parse_multiple_service(data: &[u8]) -> Option<CipMessage> {
    if data.len() < 2 {
        return None;
    }
    let count = u16::from_le_bytes([data[0], data[1]]) as usize;
    let mut offsets = Vec::with_capacity(count);
    for i in 0..count {
        let off = u16::from_le_bytes([data[2 + i * 2], data[3 + i * 2]]) as usize;
        offsets.push(off);
    }

    let mut reads = Vec::new();
    let mut writes = Vec::new();

    for (i, &off) in offsets.iter().enumerate() {
        let end = if i + 1 < count {
            offsets[i + 1]
        } else {
            data.len()
        };
        let sub = data.get(off..end)?;
        let svc = *sub.first()?;
        match svc {
            0x4C => {
                // ReadTag
                let path_words = *sub.get(1)? as usize;
                let path = sub.get(2..2 + path_words * 2)?;
                reads.push(parse_tag_name(path).unwrap_or_else(|| "<?>".into()));
            }
            0x4D => {
                // WriteTag
                if let Some(wt) = parse_write_tag(sub) {
                    writes.push(wt);
                }
            }
            _ => {}
        }
    }

    // Classify
    if !writes.is_empty() {
        Some(CipMessage::MultiWrite(writes))
    } else if reads.len() == 2 && reads[0] == "ElePosition_OUT" && reads[1] == "AziPosition_OUT" {
        Some(CipMessage::PollPosition)
    } else {
        Some(CipMessage::MultiRead(reads))
    }
}

/// Parse a WriteTag sub-service (works for both standalone and sub-service).
fn parse_write_tag(data: &[u8]) -> Option<WriteTag> {
    // service(1) + path_words(1) + path(N) + type(2) + count(2) + value(M)
    let path_words = *data.get(1)? as usize;
    let path = data.get(2..2 + path_words * 2)?;
    let app = data.get(2 + path_words * 2..)?;
    if app.len() < 4 {
        return None;
    }
    let data_type = CipType::from(u16::from_le_bytes([app[0], app[1]]));
    let count = u16::from_le_bytes([app[2], app[3]]);
    let raw_value = app.get(4..).unwrap_or(&[]).to_vec();
    let tag_name = parse_tag_name(path).unwrap_or_else(|| "<?>".into());
    Some(WriteTag {
        tag_name,
        data_type,
        count,
        raw_value,
    })
}

// ── Position response decoder ─────────────────────────────────────────────────

/// The Rotator replies to PollPosition with a MultipleServicePacket response.
/// Response structure (after stripping seq_counter):
///   service (0x8A = 0x0A|0x80) | reserved | status | ext_status_size
///   then MSP response data: count(2) + offsets(count*2) + sub-responses
///
/// Each sub-response for ReadTag:
///   0xCC | reserved | status | ext_status_size | cip_type(2) | value(4 bytes for REAL)
#[derive(Debug, Clone, Copy)]
pub struct RotatorPosition {
    pub elevation: f32, // ElePosition_OUT (degrees)
    pub azimuth: f32,   // AziPosition_OUT (degrees)
}

/// Try to decode a position response from CIP bytes (without seq counter).
pub fn parse_position_response(cip: &[u8]) -> Option<RotatorPosition> {
    // Outer service must be 0x8A (MultipleServicePacket response)
    if cip.first().copied()? != 0x8A {
        return None;
    }
    if cip.get(2).copied()? != 0x00 {
        return None;
    } // status must be success

    // App data starts at byte 4 (skip svc/reserved/status/ext_status_size)
    let msp = cip.get(4..)?;
    if msp.len() < 2 {
        return None;
    }

    let count = u16::from_le_bytes([msp[0], msp[1]]) as usize;
    if count != 2 {
        return None;
    }

    let mut offsets = Vec::with_capacity(count);
    for i in 0..count {
        offsets.push(u16::from_le_bytes([msp[2 + i * 2], msp[3 + i * 2]]) as usize);
    }

    let mut values = Vec::with_capacity(2);
    for (i, &off) in offsets.iter().enumerate() {
        let end = if i + 1 < count {
            offsets[i + 1]
        } else {
            msp.len()
        };
        let sub = msp.get(off..end)?;
        // sub-response: svc(1)=0xCC res(1) status(1) ext_size(1) type(2) value(4)
        if sub.len() < 10 {
            return None;
        }
        if sub[0] != 0xCC {
            return None;
        } // ReadTag response
        if sub[2] != 0x00 {
            return None;
        } // status success
        let cip_type = CipType::from(u16::from_le_bytes([sub[4], sub[5]]));
        if cip_type != CipType::Real {
            return None;
        }
        let fval = f32::from_le_bytes([sub[6], sub[7], sub[8], sub[9]]);
        values.push(fval);
    }

    if values.len() < 2 {
        return None;
    }
    Some(RotatorPosition {
        elevation: values[0],
        azimuth: values[1],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Helper to build a ReadTag sub-service bytes ──────────────────────────

    fn build_read_tag_sub(tag: &str, elem_count: u16) -> Vec<u8> {
        let tag_bytes = tag.as_bytes();
        let padded_len = tag_bytes.len() + (tag_bytes.len() % 2); // word-align
        let path_bytes = 2 + padded_len; // 0x91 + len + name + pad
        let path_words = path_bytes / 2;
        let mut v = Vec::new();
        v.push(0x4C); // ReadTag
        v.push(path_words as u8);
        v.push(0x91); // symbolic segment
        v.push(tag_bytes.len() as u8);
        v.extend_from_slice(tag_bytes);
        if tag_bytes.len() % 2 != 0 {
            v.push(0x00);
        }
        v.extend_from_slice(&elem_count.to_le_bytes());
        v
    }

    fn build_write_tag_sub(tag: &str, cip_type: u16, value: &[u8]) -> Vec<u8> {
        let tag_bytes = tag.as_bytes();
        let padded_len = tag_bytes.len() + (tag_bytes.len() % 2);
        let path_words = (2 + padded_len) / 2;
        let mut v = Vec::new();
        v.push(0x4D);
        v.push(path_words as u8);
        v.push(0x91);
        v.push(tag_bytes.len() as u8);
        v.extend_from_slice(tag_bytes);
        if tag_bytes.len() % 2 != 0 {
            v.push(0x00);
        }
        v.extend_from_slice(&cip_type.to_le_bytes());
        v.extend_from_slice(&1u16.to_le_bytes()); // count = 1
        v.extend_from_slice(value);
        v
    }

    fn build_msp(subs: &[Vec<u8>]) -> Vec<u8> {
        // MultipleServicePacket: path targets Class=0x02, Inst=0x01
        let mut app = Vec::new();
        let count = subs.len() as u16;
        app.extend_from_slice(&count.to_le_bytes());
        let base_offset = 2 + count as usize * 2; // count(2) + offsets(n*2)
        let mut cur = base_offset;
        for sub in subs {
            app.extend_from_slice(&(cur as u16).to_le_bytes());
            cur += sub.len();
        }
        for sub in subs {
            app.extend_from_slice(sub);
        }

        // Wrap in CIP: svc=0x0A + path_words=2 + path[20 02 24 01]
        let mut cip = Vec::new();
        cip.push(0x0A); // MultipleServicePacket
        cip.push(0x02); // path words
        cip.extend_from_slice(&[0x20, 0x02, 0x24, 0x01]); // Class=0x02, Inst=1
        cip.extend_from_slice(&app);
        cip
    }

    // ── Tests ─────────────────────────────────────────────────────────────────

    #[test]
    fn poll_position_classified() {
        let ele_sub = build_read_tag_sub("ElePosition_OUT", 1);
        let azi_sub = build_read_tag_sub("AziPosition_OUT", 1);
        let cip = build_msp(&[ele_sub, azi_sub]);
        assert!(matches!(parse_cip(&cip), Some(CipMessage::PollPosition)));
    }

    #[test]
    fn multi_read_motor_status() {
        let subs = vec![
            build_read_tag_sub("M1_Ele_Engaged", 1),
            build_read_tag_sub("M0_Azi_SC_Busy", 1),
        ];
        let cip = build_msp(&subs);
        match parse_cip(&cip) {
            Some(CipMessage::MultiRead(tags)) => {
                assert_eq!(tags[0], "M1_Ele_Engaged");
                assert_eq!(tags[1], "M0_Azi_SC_Busy");
            }
            other => panic!("Expected MultiRead, got {:?}", other),
        }
    }

    #[test]
    fn write_real_azimuth_jerk() {
        let val: f32 = 40.0;
        let sub = build_write_tag_sub("Azi_Commanded_Jerk", 0xCA, &val.to_le_bytes());
        let cip = build_msp(&[sub]);
        match parse_cip(&cip) {
            Some(CipMessage::MultiWrite(writes)) => {
                assert_eq!(writes.len(), 1);
                assert_eq!(writes[0].tag_name, "Azi_Commanded_Jerk");
                assert_eq!(writes[0].data_type, CipType::Real);
                assert!((writes[0].as_real().unwrap() - 40.0).abs() < 0.001);
            }
            other => panic!("Expected MultiWrite, got {:?}", other),
        }
    }

    #[test]
    fn write_bool_arm() {
        let sub = build_write_tag_sub("M1_Ele_Arm", 0xC1, &[0x01, 0x00]);
        let cip = build_msp(&[sub]);
        match parse_cip(&cip) {
            Some(CipMessage::MultiWrite(writes)) => {
                assert_eq!(writes[0].tag_name, "M1_Ele_Arm");
                assert_eq!(writes[0].data_type, CipType::Bool);
                assert_eq!(writes[0].as_bool(), Some(true));
            }
            other => panic!("Expected MultiWrite, got {:?}", other),
        }
    }

    #[test]
    fn write_bool_false() {
        let sub = build_write_tag_sub("M0_Azi_StopCommand", 0xC1, &[0x00, 0x00]);
        let cip = build_msp(&[sub]);
        match parse_cip(&cip) {
            Some(CipMessage::MultiWrite(writes)) => {
                assert_eq!(writes[0].as_bool(), Some(false));
            }
            other => panic!("Expected MultiWrite, got {:?}", other),
        }
    }

    #[test]
    fn multi_write_motion_params() {
        let subs = vec![
            build_write_tag_sub("Azi_Commanded_Jerk", 0xCA, &40.0f32.to_le_bytes()),
            build_write_tag_sub("Azi_Commanded_Deceleration", 0xCA, &25.0f32.to_le_bytes()),
            build_write_tag_sub("Azi_Commanded_Velocity", 0xCA, &0.0f32.to_le_bytes()),
            build_write_tag_sub("Azi_Commanded_Acceleration", 0xCA, &25.0f32.to_le_bytes()),
        ];
        let cip = build_msp(&subs);
        match parse_cip(&cip) {
            Some(CipMessage::MultiWrite(writes)) => {
                assert_eq!(writes.len(), 4);
                assert!((writes[0].as_real().unwrap() - 40.0).abs() < 0.001);
                assert!((writes[1].as_real().unwrap() - 25.0).abs() < 0.001);
            }
            other => panic!("Expected MultiWrite, got {:?}", other),
        }
    }

    #[test]
    fn parse_position_response_success() {
        // Build a MultipleServicePacket response for Ele=90.0, Azi=0.0
        fn sub_resp(fval: f32) -> Vec<u8> {
            let mut v = Vec::new();
            v.push(0xCC); // ReadTag response
            v.push(0x00); // reserved
            v.push(0x00); // status = success
            v.push(0x00); // ext status size = 0
            v.extend_from_slice(&0x00CAu16.to_le_bytes()); // type = REAL
            v.extend_from_slice(&fval.to_le_bytes());
            v
        }

        let ele_sub = sub_resp(90.0);
        let azi_sub = sub_resp(0.0);
        let base_off = 2 + 2 * 2; // count(2) + 2*offset(2)
        let off0 = base_off;
        let off1 = base_off + ele_sub.len();

        let mut msp = Vec::new();
        msp.extend_from_slice(&2u16.to_le_bytes());
        msp.extend_from_slice(&(off0 as u16).to_le_bytes());
        msp.extend_from_slice(&(off1 as u16).to_le_bytes());
        msp.extend_from_slice(&ele_sub);
        msp.extend_from_slice(&azi_sub);

        // Wrap in outer response: svc=0x8A res=0 status=0 ext=0 + msp
        let mut cip = vec![0x8A, 0x00, 0x00, 0x00];
        cip.extend_from_slice(&msp);

        let pos = parse_position_response(&cip).unwrap();
        assert!((pos.elevation - 90.0).abs() < 0.001);
        assert!((pos.azimuth - 0.0).abs() < 0.001);
    }

    #[test]
    fn get_attribute_all() {
        let cip = vec![0x01, 0x02, 0x20, 0x01, 0x24, 0x01];
        assert!(matches!(parse_cip(&cip), Some(CipMessage::GetAttributeAll)));
    }
}
