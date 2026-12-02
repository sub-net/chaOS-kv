//! Host IPv6 RESP2 test & benchmark client for `chaOS-kv`.
//!
//! Modes:
//! - `--dgram <host.sock> <guest.sock> <guest_ipv6> <port> <phase> [--mtu 9000]`
//!   Speaks real IPv6 NDP + TCP + RESP2 directly over QEMU `-netdev dgram` UNIX sockets
//!   (no root / TAP bridge required; runs cleanly in CI and locally).
//! - `--tcp <[ipv6]:port> [--bench <N>]`
//!   Connects to a live Proxmox/networked `chaOS-kv` VM over standard OS IPv6 TCP.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixDatagram;
use std::time::{Duration, Instant as StdInstant};

use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, Ipv6Address, Ipv6Cidr};

struct DgramNic {
    sock: UnixDatagram,
    peer: String,
    rx_queue: VecDeque<Vec<u8>>,
    ip_mtu: usize,
}

impl DgramNic {
    fn new(local: &str, peer: &str, ip_mtu: usize) -> Self {
        let _ = std::fs::remove_file(local);
        let sock = UnixDatagram::bind(local).expect("bind host dgram socket");
        sock.set_nonblocking(true).expect("set nonblocking");
        Self {
            sock,
            peer: peer.to_owned(),
            rx_queue: VecDeque::new(),
            ip_mtu,
        }
    }

    fn drain_rx(&mut self) {
        let mut buf = vec![0u8; self.ip_mtu + 64];
        loop {
            match self.sock.recv(&mut buf) {
                Ok(n) if n > 0 => self.rx_queue.push_back(buf[..n].to_vec()),
                _ => break,
            }
        }
    }
}

struct HostRxToken(Vec<u8>);
impl RxToken for HostRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct HostTxToken<'a>(&'a DgramNic);
impl TxToken for HostTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        let _ = self.0.sock.send_to(&buf, &self.0.peer);
        r
    }
}

impl Device for DgramNic {
    type RxToken<'a> = HostRxToken where Self: 'a;
    type TxToken<'a> = HostTxToken<'a> where Self: 'a;

    fn receive(&mut self, _ts: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.drain_rx();
        let pkt = self.rx_queue.pop_front()?;
        Some((HostRxToken(pkt), HostTxToken(self)))
    }

    fn transmit(&mut self, _ts: Instant) -> Option<Self::TxToken<'_>> {
        Some(HostTxToken(self))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 14 + self.ip_mtu;
        caps.max_burst_size = Some(16);
        caps
    }
}

fn encode_resp(args: &[&str]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for a in args {
        out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        out.extend_from_slice(a.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

fn dgram_exchange(
    nic: &mut DgramNic,
    iface: &mut Interface,
    guest_ip: Ipv6Address,
    port: u16,
    local_port: u16,
    req_bytes: &[u8],
    expected_replies: usize,
) -> Vec<u8> {
    let mut sockets = SocketSet::new(vec![]);
    let sock = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 65536]),
        tcp::SocketBuffer::new(vec![0u8; 65536]),
    );
    let handle = sockets.add(sock);
    let t0 = StdInstant::now();
    let deadline = t0 + Duration::from_secs(12);

    let cx = iface.context();
    sockets
        .get_mut::<tcp::Socket>(handle)
        .connect(cx, (IpAddress::Ipv6(guest_ip), port), local_port)
        .expect("tcp connect");

    let mut sent = 0usize;
    let mut resp = Vec::new();
    let mut tmp = [0u8; 8192];

    while StdInstant::now() < deadline {
        let now = Instant::from_micros(t0.elapsed().as_micros() as i64);
        let _ = iface.poll(now, nic, &mut sockets);
        let s = sockets.get_mut::<tcp::Socket>(handle);

        if sent < req_bytes.len() && s.can_send() {
            if let Ok(n) = s.send_slice(&req_bytes[sent..]) {
                sent += n;
            }
        }
        while s.can_recv() {
            match s.recv_slice(&mut tmp) {
                Ok(0) => break,
                Ok(n) => resp.extend_from_slice(&tmp[..n]),
                Err(_) => break,
            }
        }
        if sent == req_bytes.len() && count_resp_replies(&resp) >= expected_replies {
            s.close();
            // Pump FIN cleanly
            for _ in 0..8 {
                let now = Instant::from_micros(t0.elapsed().as_micros() as i64);
                let _ = iface.poll(now, nic, &mut sockets);
                std::thread::sleep(Duration::from_millis(1));
            }
            return resp;
        }
        if !s.is_open() {
            break;
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    panic!(
        "timeout waiting for {expected_replies} RESP replies (got {} bytes: {:?})",
        resp.len(),
        String::from_utf8_lossy(&resp)
    );
}

fn count_resp_replies(buf: &[u8]) -> usize {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < buf.len() {
        let Some(next) = skip_one_resp(buf, pos) else {
            break;
        };
        pos = next;
        count += 1;
    }
    count
}

fn skip_one_resp(buf: &[u8], pos: usize) -> Option<usize> {
    if pos >= buf.len() {
        return None;
    }
    let crlf = buf[pos..].windows(2).position(|w| w == b"\r\n")? + pos;
    match buf[pos] {
        b'+' | b'-' | b':' => Some(crlf + 2),
        b'$' => {
            let n: isize = std::str::from_utf8(&buf[pos + 1..crlf]).ok()?.parse().ok()?;
            if n < 0 {
                Some(crlf + 2)
            } else {
                let end = crlf + 2 + n as usize + 2;
                (end <= buf.len()).then_some(end)
            }
        }
        b'*' => {
            let n: isize = std::str::from_utf8(&buf[pos + 1..crlf]).ok()?.parse().ok()?;
            let mut cur = crlf + 2;
            if n <= 0 {
                return Some(cur);
            }
            for _ in 0..n {
                cur = skip_one_resp(buf, cur)?;
            }
            Some(cur)
        }
        _ => None,
    }
}

fn run_dgram_mode(args: &[String]) {
    let host_sock = &args[2];
    let guest_sock = &args[3];
    let guest_ip_str = &args[4];
    let port: u16 = args[5].parse().expect("port");
    let phase = args[6].as_str();
    let ip_mtu: usize = args
        .get(7)
        .and_then(|s| s.parse().ok())
        .unwrap_or(9000);

    let guest_ip: Ipv6Address = guest_ip_str.parse().expect("valid IPv6");
    let host_ip = Ipv6Address::new(0xfd00, 0xdead, 0xbeef, 0, 0, 0, 0, 1);

    let mut nic = DgramNic::new(host_sock, guest_sock, ip_mtu);
    let mac = EthernetAddress([0x02, 0xca, 0xfe, 0x00, 0x00, 0x01]);
    let mut cfg = Config::new(HardwareAddress::Ethernet(mac));
    cfg.random_seed = 0x5150_7777;
    let mut iface = Interface::new(cfg, &mut nic, Instant::ZERO);
    iface.update_ip_addrs(|addrs| {
        addrs.push(IpCidr::Ipv6(Ipv6Cidr::new(host_ip, 64))).unwrap();
    });

    match phase {
        "phase1" => {
            // 1. Wait until guest responds to PING
            let r = dgram_exchange(&mut nic, &mut iface, guest_ip, port, 41001, &encode_resp(&["PING"]), 1);
            assert_eq!(r, b"+PONG\r\n");
            println!("[phase1] PING -> +PONG");

            // 2. Pipelined SET + GET + INCR x3 + MGET + SET NX/XX + TTL
            let mut pipe = Vec::new();
            pipe.extend_from_slice(&encode_resp(&["SET", "greeting", "hello-chaos-kv"]));
            pipe.extend_from_slice(&encode_resp(&["GET", "greeting"]));
            pipe.extend_from_slice(&encode_resp(&["SET", "greeting", "should-skip", "NX"]));
            pipe.extend_from_slice(&encode_resp(&["INCR", "counter"]));
            pipe.extend_from_slice(&encode_resp(&["INCR", "counter"]));
            pipe.extend_from_slice(&encode_resp(&["INCRBY", "counter", "40"]));
            pipe.extend_from_slice(&encode_resp(&["MGET", "greeting", "counter", "missing"]));
            pipe.extend_from_slice(&encode_resp(&["SET", "persisted", "survives-reboot-42"]));
            pipe.extend_from_slice(&encode_resp(&["SET", "ephemeral", "bye-soon", "PX", "120"]));
            pipe.extend_from_slice(&encode_resp(&["GET", "ephemeral"]));

            let out = dgram_exchange(&mut nic, &mut iface, guest_ip, port, 41002, &pipe, 10);
            let out_s = String::from_utf8_lossy(&out);
            assert!(out_s.contains("+OK\r\n$14\r\nhello-chaos-kv\r\n$-1\r\n:1\r\n:2\r\n:42\r\n"));
            assert!(out_s.contains("*3\r\n$14\r\nhello-chaos-kv\r\n$2\r\n42\r\n$-1\r\n"));
            assert!(out_s.contains("$8\r\nbye-soon\r\n"));
            println!("[phase1] pipelined SET/GET/NX/INCR/MGET/TTL -> OK");

            // 3. Verify TTL expiry after 180 ms
            std::thread::sleep(Duration::from_millis(180));
            let exp = dgram_exchange(
                &mut nic,
                &mut iface,
                guest_ip,
                port,
                41003,
                &encode_resp(&["GET", "ephemeral"]),
                1,
            );
            assert_eq!(exp, b"$-1\r\n", "ephemeral key should have expired");
            println!("[phase1] TTL expiry verified (PX 120 -> nil)");

            // 4. Pipelined 200x GET benchmark over IPv6 MTU 9000
            let mut bench = Vec::new();
            for _ in 0..200 {
                bench.extend_from_slice(&encode_resp(&["GET", "persisted"]));
            }
            let bt0 = StdInstant::now();
            let bout = dgram_exchange(&mut nic, &mut iface, guest_ip, port, 41004, &bench, 200);
            let bt_ms = bt0.elapsed().as_secs_f64() * 1000.0;
            assert_eq!(count_resp_replies(&bout), 200);
            println!(
                "[phase1] 200x pipelined GET over IPv6 MTU {}: {:.2} ms ({:.0} ops/s)",
                ip_mtu,
                bt_ms,
                200.0 / (bt_ms / 1000.0)
            );
        }
        "phase2" => {
            // Post-reboot persistence verification against fresh cold VM with same NVDIMM!
            let mut pipe = Vec::new();
            pipe.extend_from_slice(&encode_resp(&["MGET", "persisted", "greeting", "counter"]));
            pipe.extend_from_slice(&encode_resp(&["INFO"]));
            let out = dgram_exchange(&mut nic, &mut iface, guest_ip, port, 42001, &pipe, 2);
            let out_s = String::from_utf8_lossy(&out);
            assert!(
                out_s.contains("$18\r\nsurvives-reboot-42\r\n$14\r\nhello-chaos-kv\r\n$2\r\n42\r\n"),
                "NVDIMM replay mismatch: {out_s}"
            );
            assert!(out_s.contains("nvdimm_attached:true"), "missing nvdimm_attached:true in INFO");
            assert!(out_s.contains("ip_mtu:9000"), "missing ip_mtu:9000 in INFO");
            println!("[phase2] COLD REBOOT NVDIMM PERSISTENCE VERIFIED:");
            println!("  persisted = survives-reboot-42");
            println!("  greeting  = hello-chaos-kv");
            println!("  counter   = 42");
            if let Some(info_pos) = out_s.find("# Server") {
                println!("{}", &out_s[info_pos..].trim());
            }
        }
        "ha-primary" => {
            let mut pipe = Vec::new();
            pipe.extend_from_slice(&encode_resp(&["ROLE"]));
            pipe.extend_from_slice(&encode_resp(&["SET", "ha:key", "replicated-over-raw-l2-88b5"]));
            pipe.extend_from_slice(&encode_resp(&["INCR", "ha:counter"]));
            pipe.extend_from_slice(&encode_resp(&["INCR", "ha:counter"]));
            pipe.extend_from_slice(&encode_resp(&["INCR", "ha:counter"]));
            pipe.extend_from_slice(&encode_resp(&["SET", "ha:temp", "delete-me"]));
            pipe.extend_from_slice(&encode_resp(&["DEL", "ha:temp"]));
            pipe.extend_from_slice(&encode_resp(&["INFO"]));
            let out = dgram_exchange(&mut nic, &mut iface, guest_ip, port, 43001, &pipe, 8);
            let out_s = String::from_utf8_lossy(&out);
            assert!(out_s.contains("$7\r\nprimary\r\n"), "expected primary role: {out_s}");
            assert!(out_s.contains(":1\r\n:2\r\n:3\r\n"), "expected INCR 1..3: {out_s}");
            assert!(out_s.contains("l2_attached:true"), "missing l2_attached:true on primary");
            assert!(out_s.contains("l2_tx_frames:6"), "expected 6 L2 TX frames on primary: {out_s}");
            println!("[ha-primary] wrote 6 mutations -> broadcast over raw L2 EtherType 0x88B5 (MTU 9000)");
        }
        "ha-replica" => {
            let mut pipe = Vec::new();
            pipe.extend_from_slice(&encode_resp(&["ROLE"]));
            pipe.extend_from_slice(&encode_resp(&["MGET", "ha:key", "ha:counter", "ha:temp"]));
            pipe.extend_from_slice(&encode_resp(&["SET", "blocked", "nope"]));
            pipe.extend_from_slice(&encode_resp(&["INFO"]));
            let out = dgram_exchange(&mut nic, &mut iface, guest_ip, port, 43002, &pipe, 4);
            let out_s = String::from_utf8_lossy(&out);
            assert!(out_s.contains("$7\r\nreplica\r\n"), "expected replica role: {out_s}");
            assert!(
                out_s.contains("$27\r\nreplicated-over-raw-l2-88b5\r\n$1\r\n3\r\n$-1\r\n"),
                "L2 replication mismatch on replica: {out_s}"
            );
            assert!(out_s.contains("-READONLY"), "replica must reject direct writes: {out_s}");
            assert!(out_s.contains("l2_attached:true"), "missing l2_attached:true on replica");
            assert!(out_s.contains("l2_replicated_ops:6"), "expected 6 replicated ops on replica: {out_s}");
            println!("[ha-replica] LIVE RAW L2 (0x88B5) REPLICATION VERIFIED ON STANDBY VM:");
            println!("  ha:key     = replicated-over-raw-l2-88b5");
            println!("  ha:counter = 3");
            println!("  ha:temp    = nil (DEL replicated)");
            println!("  write guard= -READONLY");
            if let Some(info_pos) = out_s.find("# Replication") {
                println!("{}", &out_s[info_pos..].trim());
            }
        }
        other => panic!("unknown phase: {other}"),
    }
}

fn run_tcp_mode(addr: &str, bench_n: usize) {
    let mut stream = TcpStream::connect(addr).expect("connect IPv6 TCP");
    stream.set_nodelay(true).ok();
    stream.write_all(&encode_resp(&["PING"])).unwrap();
    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).unwrap();
    println!("PING -> {}", String::from_utf8_lossy(&buf[..n]).trim());

    if bench_n > 0 {
        let mut req = Vec::new();
        for _ in 0..bench_n {
            req.extend_from_slice(&encode_resp(&["PING"]));
        }
        let t0 = StdInstant::now();
        stream.write_all(&req).unwrap();
        let mut got = Vec::new();
        while count_resp_replies(&got) < bench_n {
            let r = stream.read(&mut buf).unwrap();
            if r == 0 {
                break;
            }
            got.extend_from_slice(&buf[..r]);
        }
        let dt = t0.elapsed().as_secs_f64();
        println!(
            "{bench_n}x pipelined PING in {:.2} ms ({:.0} ops/s)",
            dt * 1000.0,
            bench_n as f64 / dt
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 7 && args[1] == "--dgram" {
        run_dgram_mode(&args);
    } else if args.len() >= 3 && args[1] == "--tcp" {
        let bench_n = args
            .get(3)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        run_tcp_mode(&args[2], bench_n);
    } else {
        eprintln!("Usage:");
        eprintln!("  kv-client --dgram <host.sock> <guest.sock> <guest_ipv6> <port> <phase1|phase2> [mtu]");
        eprintln!("  kv-client --tcp <[ipv6]:port> [bench_count]");
        std::process::exit(2);
    }
}
