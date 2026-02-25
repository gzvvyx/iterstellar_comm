// src/bin/rotator_sim.rs
//
// Simulates the Rotator device as a TCP server on port 44818.
// Performs the EtherNet/IP RegisterSession handshake, then decodes
// and prints every CIP command received from ARES.
//
// Usage:
//   cargo run --bin rotator_sim
//   cargo run --bin rotator_sim -- --port 44818

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use clap::Parser;

use interstellar_comm::cip::{self, CipMessage};
use interstellar_comm::enip::{self, Command, Header as EnipHeader};

static SESSION_COUNTER: AtomicU32 = AtomicU32::new(1);

#[derive(Parser, Debug)]
#[command(
    name = "rotator_sim",
    about = "Simulate the Rotator EtherNet/IP device"
)]
struct Args {
    #[arg(short, long, default_value = "44818")]
    port: u16,

    #[arg(short, long)]
    verbose: bool,
}

fn main() {
    env_logger::init();
    let args = Args::parse();

    let listener = TcpListener::bind(format!("0.0.0.0:{}", args.port)).unwrap_or_else(|e| {
        eprintln!("Bind error: {}", e);
        std::process::exit(1);
    });

    println!("╔══════════════════════════════════════╗");
    println!("║   ARES Rotator Simulator             ║");
    println!("╚══════════════════════════════════════╝");
    println!("  Listening on TCP:{}", args.port);
    println!("  Waiting for ARES…");
    println!();

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let peer = s.peer_addr().map(|a| a.to_string()).unwrap_or_default();
                println!("── Connection from {} ──", peer);
                let verbose = args.verbose;
                std::thread::spawn(move || handle_client(s, verbose));
            }
            Err(e) => eprintln!("Accept error: {}", e),
        }
    }
}

fn handle_client(mut stream: TcpStream, verbose: bool) {
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut session_handle: u32;

    'outer: loop {
        let n = match stream.read(&mut tmp) {
            Ok(0) => {
                println!("── Remote closed connection ──");
                break;
            }
            Ok(n) => n,
            Err(e) => {
                eprintln!("Read error: {}", e);
                break;
            }
        };
        buf.extend_from_slice(&tmp[..n]);

        // Consume all complete EtherNet/IP frames in the buffer.
        loop {
            if buf.len() < enip::HEADER_LEN {
                break;
            }
            let data_len = u16::from_le_bytes([buf[2], buf[3]]) as usize;
            let total = enip::HEADER_LEN + data_len;
            if buf.len() < total {
                break;
            }

            let frame: Vec<u8> = buf.drain(..total).collect();
            let (hdr, enip_data) = match EnipHeader::parse(&frame) {
                Ok(v) => v,
                Err(_) => continue,
            };

            if verbose {
                println!("  RX: {}", hdr.command);
            }

            match hdr.command {
                Command::RegisterSession => {
                    session_handle = SESSION_COUNTER.fetch_add(1, Ordering::SeqCst);
                    println!(
                        "  HANDSHAKE RegisterSession → session=0x{:08X}",
                        session_handle
                    );
                    let resp = EnipHeader::register_session_response(session_handle);
                    if stream.write_all(&resp).is_err() {
                        break 'outer;
                    }
                }

                Command::UnRegisterSession => {
                    println!("  HANDSHAKE UnRegisterSession — closing");
                    break 'outer;
                }

                Command::SendUnitData | Command::SendRRData => {
                    let connected = hdr.command == Command::SendUnitData;
                    let items = match enip::parse_cpf(enip_data) {
                        Some(v) => v,
                        None => continue,
                    };
                    for item in &items {
                        use enip::ItemType::*;
                        if !matches!(item.item_type, ConnectedData | UnconnectedData) {
                            continue;
                        }
                        let cip_raw = if connected && item.data.len() >= 2 {
                            &item.data[2..]
                        } else {
                            item.data
                        };
                        if let Some(msg) = cip::parse_cip(cip_raw) {
                            print_message(&msg);
                        }
                    }
                }

                _ => {
                    if verbose {
                        println!("  (ignoring {})", hdr.command);
                    }
                }
            }
        }
    }
}

fn print_message(msg: &CipMessage) {
    match msg {
        CipMessage::PollPosition => {
            // High-frequency polling — print a single dot to show life
            print!(".");
            let _ = std::io::Write::flush(&mut std::io::stdout());
        }
        CipMessage::GetAttributeAll => {
            println!("\n  [probe] GetAttributeAll (identity)");
        }
        CipMessage::MultiRead(tags) => {
            println!("\n  [read]  {}", tags.join(", "));
        }
        CipMessage::WriteTag(wt) => {
            println!("\n  [cmd]   {}", wt);
        }
        CipMessage::MultiWrite(writes) => {
            println!();
            for wt in writes {
                println!("  [cmd]   {}", wt);
            }
        }
        CipMessage::Other { service, .. } => {
            println!("\n  [???]   service=0x{:02X}", service);
        }
    }
}
