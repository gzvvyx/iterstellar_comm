// src/bin/decode_pcap.rs
//
// Reads a PCAP file (link type 276 = Linux Cooked Capture v2) and decodes
// all CIP commands exchanged between ARES (10.42.0.33) and the Rotator
// (192.168.0.24) on TCP port 44818 (EtherNet/IP).
//
// Usage:
//   cargo run --bin decode_pcap -- --file network_capture.pcap
//   cargo run --bin decode_pcap -- --file network_capture.pcap --verbose

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::str::FromStr;

use clap::Parser;
use etherparse::{Ipv4Header, TcpHeader};
use pcap::Capture;

use interstellar_comm::cip::{self, CipMessage, RotatorPosition};
use interstellar_comm::enip::{self, Command};
use interstellar_comm::sll2;

const ARES_IP: &str = "10.42.0.33";
const ROTATOR_IP: &str = "192.168.0.24";

#[derive(Parser, Debug)]
#[command(
    name = "decode_pcap",
    about = "Decode ARES ↔ Rotator CIP traffic from a PCAP"
)]
struct Args {
    #[arg(short, long)]
    file: String,

    #[arg(long, default_value = ARES_IP)]
    ares: String,

    #[arg(long, default_value = ROTATOR_IP)]
    rotator: String,

    /// Also show repeated PollPosition requests (very noisy)
    #[arg(long)]
    show_polls: bool,

    /// Verbose: show all EtherNet/IP frames
    #[arg(short, long)]
    verbose: bool,
}

// Per-stream TCP reassembly buffer.
#[derive(Default)]
struct StreamBuf(Vec<u8>);

fn main() {
    env_logger::init();
    let args = Args::parse();

    let ares_ip = Ipv4Addr::from_str(&args.ares).expect("bad ARES IP");
    let rotator_ip = Ipv4Addr::from_str(&args.rotator).expect("bad Rotator IP");

    let mut cap = Capture::from_file(&args.file).unwrap_or_else(|e| {
        eprintln!("Cannot open PCAP: {}", e);
        std::process::exit(1);
    });

    let link_type = cap.get_datalink().0;

    println!("╔══════════════════════════════════════════════════════╗");
    println!("║     ARES ↔ Rotator  CIP/EtherNet-IP Decoder         ║");
    println!("╚══════════════════════════════════════════════════════╝");
    println!("  File      : {}", args.file);
    println!(
        "  Link type : {} ({})",
        link_type,
        if link_type == 276 {
            "Linux Cooked v2 ✓"
        } else {
            "unexpected!"
        }
    );
    println!("  ARES      : {}", ares_ip);
    println!("  Rotator   : {}", rotator_ip);
    println!();

    // TCP stream reassembly: key = (src_ip, src_port, dst_ip, dst_port)
    let mut streams: HashMap<(u32, u16, u32, u16), StreamBuf> = HashMap::new();

    let mut pkt_count = 0u64;
    let mut cmd_count = 0u64;
    let mut poll_count = 0u64;
    let mut last_pos: Option<RotatorPosition> = None;
    let mut t0: Option<f64> = None;

    while let Ok(packet) = cap.next_packet() {
        pkt_count += 1;
        let raw = packet.data;

        // ── Strip link-layer header ───────────────────────────────────────────
        let ip_data: &[u8] = match link_type {
            1 => {
                // Ethernet
                if raw.len() < 14 {
                    continue;
                }
                let etype = u16::from_be_bytes([raw[12], raw[13]]);
                if etype != sll2::IPV4_ETHERTYPE {
                    continue;
                }
                &raw[14..]
            }
            113 => {
                // SLL v1
                if raw.len() < 16 {
                    continue;
                }
                let proto = u16::from_be_bytes([raw[14], raw[15]]);
                if proto != sll2::IPV4_ETHERTYPE {
                    continue;
                }
                &raw[16..]
            }
            276 => {
                // SLL2
                match sll2::Sll2Header::parse(raw) {
                    Ok((hdr, rest)) => {
                        if hdr.protocol_type != sll2::IPV4_ETHERTYPE {
                            continue;
                        }
                        rest
                    }
                    Err(_) => continue,
                }
            }
            x => {
                eprintln!("Unsupported link type {}", x);
                continue;
            }
        };

        // ── Parse IPv4 ────────────────────────────────────────────────────────
        let (ip_hdr, ip_rest) = match Ipv4Header::from_slice(ip_data) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if ip_hdr.protocol != etherparse::IpNumber(6) {
            continue;
        } // TCP only

        let src_ip = Ipv4Addr::from(ip_hdr.source);
        let dst_ip = Ipv4Addr::from(ip_hdr.destination);

        let is_ares_to_rot = src_ip == ares_ip && dst_ip == rotator_ip;
        let is_rot_to_ares = src_ip == rotator_ip && dst_ip == ares_ip;
        if !is_ares_to_rot && !is_rot_to_ares {
            continue;
        }

        // ── Parse TCP ─────────────────────────────────────────────────────────
        let (tcp_hdr, tcp_payload) = match TcpHeader::from_slice(ip_rest) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let sport = tcp_hdr.source_port;
        let dport = tcp_hdr.destination_port;
        if sport != enip::ENIP_PORT && dport != enip::ENIP_PORT {
            continue;
        }
        if tcp_payload.is_empty() {
            continue;
        }

        // Timestamp
        let ts = packet.header.ts.tv_sec as f64 + packet.header.ts.tv_usec as f64 / 1e6;
        if t0.is_none() {
            t0 = Some(ts);
        }
        let rel = ts - t0.unwrap();

        // ── Reassemble TCP stream ─────────────────────────────────────────────
        let key = (
            u32::from_be_bytes(ip_hdr.source),
            sport,
            u32::from_be_bytes(ip_hdr.destination),
            dport,
        );
        let buf = streams.entry(key).or_default();
        buf.0.extend_from_slice(tcp_payload);

        // ── Consume complete EtherNet/IP frames ───────────────────────────────
        loop {
            if buf.0.len() < enip::HEADER_LEN {
                break;
            }
            let data_len = u16::from_le_bytes([buf.0[2], buf.0[3]]) as usize;
            let total = enip::HEADER_LEN + data_len;
            if buf.0.len() < total {
                break;
            }

            let frame: Vec<u8> = buf.0.drain(..total).collect();

            let (hdr, enip_data) = match enip::Header::parse(&frame) {
                Ok(v) => v,
                Err(_) => continue,
            };

            if args.verbose {
                println!("[{:8.3}] ENIP {} {} → {}", rel, hdr.command, src_ip, dst_ip);
            }

            match hdr.command {
                Command::RegisterSession => {
                    println!(
                        "[{:8.3}] ── HANDSHAKE RegisterSession  session=0x{:08X} ──",
                        rel, hdr.session_handle
                    );
                }
                Command::SendUnitData | Command::SendRRData => {
                    let connected = hdr.command == Command::SendUnitData;
                    let items = match enip::parse_cpf(enip_data) {
                        Some(v) => v,
                        None => continue,
                    };

                    for item in &items {
                        use enip::ItemType::*;
                        match item.item_type {
                            // ARES → Rotator: decode CIP command
                            ConnectedData | UnconnectedData if is_ares_to_rot => {
                                let cip_raw = if connected && item.data.len() >= 2 {
                                    &item.data[2..] // skip seq counter
                                } else {
                                    item.data
                                };
                                if let Some(msg) = cip::parse_cip(cip_raw) {
                                    match &msg {
                                        CipMessage::PollPosition => {
                                            poll_count += 1;
                                            if args.show_polls {
                                                println!("[{:8.3}] ARES→ROT  {}", rel, msg);
                                            }
                                        }
                                        _ => {
                                            cmd_count += 1;
                                            print_ares_command(rel, &msg);
                                        }
                                    }
                                }
                            }

                            // Rotator → ARES: decode position response
                            ConnectedData | UnconnectedData if is_rot_to_ares => {
                                let cip_raw = if connected && item.data.len() >= 2 {
                                    &item.data[2..]
                                } else {
                                    item.data
                                };
                                if let Some(pos) = cip::parse_position_response(cip_raw) {
                                    let changed = last_pos.is_none()
                                        || last_pos.is_some_and(|p| {
                                            (p.elevation - pos.elevation).abs() > 0.0001
                                                || (p.azimuth - pos.azimuth).abs() > 0.0001
                                        });
                                    if changed {
                                        println!(
                                            "[{:8.3}] ROT→ARES  Ele={:8.4}°  Azi={:8.4}°",
                                            rel, pos.elevation, pos.azimuth
                                        );
                                        last_pos = Some(pos);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }

    println!();
    println!("─────────────────────────────────────────");
    println!("  Packets processed  : {}", pkt_count);
    println!("  Position polls     : {}", poll_count);
    println!("  Control commands   : {}", cmd_count);
}

fn print_ares_command(rel: f64, msg: &CipMessage) {
    match msg {
        CipMessage::GetAttributeAll => {
            println!("[{:8.3}] ARES→ROT  GetAttributeAll (identity probe)", rel);
        }
        CipMessage::MultiRead(tags) => {
            println!("[{:8.3}] ARES→ROT  READ  {}", rel, tags.join(", "));
        }
        CipMessage::WriteTag(wt) => {
            println!("[{:8.3}] ARES→ROT  {}", rel, wt);
        }
        CipMessage::MultiWrite(writes) => {
            for wt in writes {
                println!("[{:8.3}] ARES→ROT  {}", rel, wt);
            }
        }
        other => {
            println!("[{:8.3}] ARES→ROT  {}", rel, other);
        }
    }
}
