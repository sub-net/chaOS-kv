#![no_std]
#![no_main]

//! `chaOS-kv`: Ring-0 IPv6 RESP2 (Redis-compatible) in-memory and NVDIMM-persistent
//! key-value store running on `chaOS`, with optional zero-IP raw Layer-2 Ethernet
//! (`0x88B5`, MTU 9000) primary -> replica WAL streaming on NIC1.
//!
//! Example PVH `-append`:
//! `ip=2001:db8:100::20/64 port=6379 gw=2001:db8:100::1 role=primary cluster=1`

extern crate alloc;

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use chaos::ipv6::smoltcp::iface::{PollResult, SocketHandle, SocketSet, SocketStorage};
use chaos::ipv6::smoltcp::socket::tcp::{self, State as TcpState};
use chaos::ipv6::smoltcp::wire::Ipv6Address;
use chaos::{BootContext, Module, kprintln};
use kv_engine::{
    ArgBuf, ExecAction, KvStore, MSG_REPL_OP, NvdimmWal, ParseStatus, Role, ServerInfo,
    apply_repl_payload, exec_command, parse_cmdline, parse_command_into,
};

const MAX_CONNS: usize = 16;
const TCP_BUF_SIZE: usize = 32 * 1024;
const MAX_RX_STAGING: usize = 128 * 1024;

struct ConnState {
    handle: SocketHandle,
    rx_buf: Vec<u8>,
    tx_buf: Vec<u8>,
    tx_off: usize,
    closing: bool,
}

impl ConnState {
    fn reset(&mut self) {
        self.rx_buf.clear();
        self.tx_buf.clear();
        self.tx_off = 0;
        self.closing = false;
    }
}

struct ChaosKvModule;

impl Module for ChaosKvModule {
    const NAME: &'static str = "chaOS-kv";
    const VERSION: &'static str = env!("CARGO_PKG_VERSION");

    fn run(ctx: &mut BootContext) -> ! {
        let now_ms = || chaos::time::now_ns() / 1_000_000;
        let boot_mode = if chaos::features::PVH { "pvh" } else { "uefi" };

        let cmdline = resolve_cmdline(ctx);
        let net_cfg = parse_cmdline(cmdline);
        let ipv6 = Ipv6Address::from(net_cfg.ipv6);
        let ipv6_str = format!("{ipv6}");

        // Mount optional ACPI NFIT NVDIMM aperture and replay persisted WAL.
        let mut store = KvStore::new();
        let mut nvdimm_replayed_ops = 0u64;
        let mut wal: Option<NvdimmWal<'static>> = None;

        if let Some(region) = ctx
            .nvdimm
            .regions()
            .iter()
            .find(|r| r.is_persistent() && r.is_mapped())
        {
            let slice = unsafe { region.as_mut_slice() };
            if let Some((mounted, stats)) =
                NvdimmWal::mount_and_replay(slice, &mut store, now_ms())
            {
                nvdimm_replayed_ops = stats.replayed_ops;
                kprintln!(
                    "[kv]   NVDIMM WAL mounted: fresh={} replayed_ops={} keys={} used={}B/{}MiB truncated={}",
                    stats.formatted_fresh,
                    stats.replayed_ops,
                    store.len(),
                    stats.bytes_used,
                    stats.capacity_bytes / (1024 * 1024),
                    stats.truncated_tail,
                );
                wal = Some(mounted);
            }
        } else {
            kprintln!("[kv]   running in volatile RAM mode (no NVDIMM attached)");
        }

        let Some(mut net) = ctx.net.take() else {
            kprintln!("[kv]   no virtio-net-pci device attached; halting.");
            chaos::halt();
        };
        let mut l2 = ctx.l2.take();

        net.add_ipv6_cidr(ipv6, net_cfg.prefix_len);
        if let Some(gw) = net_cfg.gateway {
            net.set_default_gateway_v6(Ipv6Address::from(gw));
        }

        let mut storage: Vec<SocketStorage<'_>> = Vec::with_capacity(MAX_CONNS);
        for _ in 0..MAX_CONNS {
            storage.push(SocketStorage::EMPTY);
        }
        let mut sockets = SocketSet::new(storage);

        let mut conns: Vec<ConnState> = Vec::with_capacity(MAX_CONNS);
        for _ in 0..MAX_CONNS {
            let rx = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
            let tx = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
            let mut sock = tcp::Socket::new(rx, tx);
            let _ = sock.listen(net_cfg.port);
            let handle = sockets.add(sock);
            conns.push(ConnState {
                handle,
                rx_buf: Vec::with_capacity(4096),
                tx_buf: Vec::with_capacity(4096),
                tx_off: 0,
                closing: false,
            });
        }

        let ip_mtu = net.ip_mtu();
        let l2_mtu = l2.as_ref().map_or(0, |f| f.ip_mtu());
        kprintln!(
            "[kv]   READY mode={} role={} cluster={} listen=[{}]:{}/{} mtu={} conns={} nvdimm={} l2={} (l2_mtu={}) keys={} boot_us={}",
            boot_mode,
            net_cfg.role.as_str(),
            net_cfg.cluster_id,
            ipv6_str,
            net_cfg.port,
            net_cfg.prefix_len,
            ip_mtu,
            MAX_CONNS,
            wal.is_some(),
            l2.is_some(),
            l2_mtu,
            store.len(),
            chaos::time::now_ns() / 1_000,
        );

        let mut ops_total = 0u64;
        let mut l2_replicated_ops = 0u64;
        let mut last_repl_seq = 0u64;
        let mut last_sweep_ms = now_ms();
        let mut last_activity_ms = last_sweep_ms;
        let mut tmp_rx = [0u8; 8192];
        let mut repl_queue: Vec<Vec<u8>> = Vec::with_capacity(16);

        loop {
            let mut did_work = net.poll(&mut sockets) == PollResult::SocketStateChanged;
            let t_ms = now_ms();

            // Poll raw Layer-2 Ethernet fabric (0x88B5) on NIC1.
            if let Some(ref mut fabric) = l2 {
                let cluster_id = net_cfg.cluster_id;
                let role = net_cfg.role;
                let rx_n = fabric.poll_recv(|frame| {
                    if role == Role::Replica
                        && frame.cluster_id == cluster_id
                        && frame.msg_type == MSG_REPL_OP
                        && frame.seq > last_repl_seq
                        && apply_repl_payload(frame.payload, &mut store, wal.as_mut(), t_ms)
                    {
                        last_repl_seq = frame.seq;
                        l2_replicated_ops = l2_replicated_ops.saturating_add(1);
                    }
                });
                if rx_n > 0 {
                    did_work = true;
                }
            }

            if t_ms.saturating_sub(last_sweep_ms) >= 1_000 {
                let _ = store.sweep_expired(t_ms);
                last_sweep_ms = t_ms;
            }

            let mut active_conns = 0usize;
            for c in &conns {
                let s = sockets.get::<tcp::Socket>(c.handle);
                if matches!(s.state(), TcpState::Established | TcpState::CloseWait) {
                    active_conns += 1;
                }
            }

            for c in &mut conns {
                let sock = sockets.get_mut::<tcp::Socket>(c.handle);

                if !sock.is_open() {
                    c.reset();
                    let _ = sock.listen(net_cfg.port);
                    continue;
                }

                // 1. Drain any pending outgoing response bytes first.
                if c.tx_off < c.tx_buf.len() && sock.can_send() {
                    if let Ok(sent) = sock.send_slice(&c.tx_buf[c.tx_off..]) {
                        if sent > 0 {
                            did_work = true;
                        }
                        c.tx_off += sent;
                        if c.tx_off >= c.tx_buf.len() {
                            c.tx_buf.clear();
                            c.tx_off = 0;
                        }
                    }
                }

                // 2. Receive incoming bytes and execute pipelined RESP2 commands.
                while sock.can_recv() && c.rx_buf.len() < MAX_RX_STAGING && !c.closing {
                    match sock.recv_slice(&mut tmp_rx) {
                        Ok(0) => break,
                        Ok(n) => {
                            did_work = true;
                            c.rx_buf.extend_from_slice(&tmp_rx[..n]);
                        }
                        Err(_) => break,
                    }
                }

                if !c.rx_buf.is_empty() && !c.closing {
                    let mut arg_buf = ArgBuf::default();
                    let mut consumed_total = 0usize;
                    let mut l2_sent_any = false;
                    while consumed_total < c.rx_buf.len() {
                        match parse_command_into(&c.rx_buf[consumed_total..], &mut arg_buf) {
                            ParseStatus::Command { argc, consumed } => {
                                let args = arg_buf.as_slice(argc);
                                did_work = true;
                                ops_total += 1;
                                let is_info =
                                    !args.is_empty() && args[0].eq_ignore_ascii_case(b"INFO");
                                let (heap_used_bytes, heap_free_bytes) = if is_info {
                                    chaos::heap::stats().unwrap_or((0, 0))
                                } else {
                                    (0, 0)
                                };
                                let (l2_attached, l2_tx_frames, l2_rx_frames) = match l2.as_ref() {
                                    Some(f) => (true, f.tx_frames(), f.rx_frames()),
                                    None => (false, 0, 0),
                                };
                                let info = ServerInfo {
                                    version: Self::VERSION,
                                    boot_mode,
                                    role: net_cfg.role,
                                    cluster_id: net_cfg.cluster_id,
                                    uptime_ms: t_ms,
                                    ip_mtu,
                                    ipv6_str: &ipv6_str,
                                    port: net_cfg.port,
                                    ops_total,
                                    active_conns,
                                    nvdimm_replayed_ops,
                                    heap_used_bytes,
                                    heap_free_bytes,
                                    l2_attached,
                                    l2_mtu,
                                    l2_tx_frames,
                                    l2_rx_frames,
                                    l2_replicated_ops,
                                    rx_irq_armed: is_info
                                        && net.rx_irq_capable()
                                        && l2.as_ref().is_none_or(|f| f.rx_irq_capable()),
                                    lapic_wakeups: if is_info {
                                        chaos::idt::lapic_wakeups()
                                    } else {
                                        0
                                    },
                                    irq_wakeups: if is_info {
                                        chaos::idt::irq_wakeups()
                                    } else {
                                        0
                                    },
                                };
                                repl_queue.clear();
                                let act = exec_command(
                                    &mut store,
                                    wal.as_mut(),
                                    args,
                                    t_ms,
                                    &info,
                                    &mut c.tx_buf,
                                    &mut repl_queue,
                                );
                                // Primary queues replicated mutations and rings one TX doorbell per batch.
                                if net_cfg.role == Role::Primary
                                    && let Some(ref mut fabric) = l2
                                {
                                    for pkt in &repl_queue {
                                        if fabric
                                            .broadcast_queued(net_cfg.cluster_id, MSG_REPL_OP, pkt)
                                            .is_some()
                                        {
                                            l2_replicated_ops = l2_replicated_ops.saturating_add(1);
                                            l2_sent_any = true;
                                        }
                                    }
                                }
                                consumed_total += consumed;
                                if act == ExecAction::Quit {
                                    c.closing = true;
                                    break;
                                }
                            }
                            ParseStatus::Incomplete => break,
                            ParseStatus::Error(msg) => {
                                kv_engine::resp::write_err(&mut c.tx_buf, msg);
                                c.closing = true;
                                consumed_total = c.rx_buf.len();
                                break;
                            }
                        }
                    }
                    if l2_sent_any
                        && let Some(ref fabric) = l2
                    {
                        fabric.flush_tx();
                    }
                    if consumed_total > 0 {
                        c.rx_buf.drain(..consumed_total);
                    }
                }

                // 3. Flush newly produced responses immediately.
                if c.tx_off < c.tx_buf.len() && sock.can_send() {
                    if let Ok(sent) = sock.send_slice(&c.tx_buf[c.tx_off..]) {
                        if sent > 0 {
                            did_work = true;
                        }
                        c.tx_off += sent;
                        if c.tx_off >= c.tx_buf.len() {
                            c.tx_buf.clear();
                            c.tx_off = 0;
                        }
                    }
                }

                // 4. Cleanly close when peer closed or QUIT completed flushing.
                if (c.closing || sock.state() == TcpState::CloseWait) && c.tx_off >= c.tx_buf.len()
                {
                    did_work = true;
                    sock.close();
                }
            }

            if chaos::serial::poll_console() {
                did_work = true;
                kprintln!(
                    "[kv]   STATUS uptime={}s listen=[{}]:{} mtu={} keys={} ops={} conns={} timer_wake={} irq_wake={}",
                    t_ms / 1_000,
                    ipv6_str,
                    net_cfg.port,
                    ip_mtu,
                    store.len(),
                    ops_total,
                    active_conns,
                    chaos::idt::lapic_wakeups(),
                    chaos::idt::irq_wakeups(),
                );
            }

            if did_work {
                last_activity_ms = t_ms;
                core::hint::spin_loop();
            } else if t_ms.saturating_sub(last_activity_ms) >= 2 {
                // Arm VirtIO MSI-X RX interrupts across all attached NICs before `hlt` so
                // incoming packets wake the vCPU immediately while idle timer ticks drop to ~4 Hz.
                let irq_armed = net.rx_irq_capable()
                    && l2.as_ref().is_none_or(|f| f.rx_irq_capable());
                if irq_armed {
                    net.set_rx_irq(true);
                    if let Some(ref mut fabric) = l2 {
                        fabric.set_rx_irq(true);
                    }
                }
                // Re-check used rings after the `SeqCst` fence in `set_rx_irq(true)` to avoid
                // any lost wakeup if a frame landed before the host observed `avail.flags == 0`.
                if !net.has_rx_ready() && !l2.as_ref().is_some_and(|f| f.has_rx_ready()) {
                    let fallback_us = if irq_armed { 250_000 } else { 1_000 };
                    let wait_us = match net.poll_delay_us(&sockets) {
                        Some(0) => 0,
                        Some(d) => d.clamp(100, fallback_us),
                        None => fallback_us,
                    };
                    if wait_us > 0 {
                        let _ = chaos::idle_us(wait_us);
                    }
                }
                if irq_armed {
                    net.set_rx_irq(false);
                    if let Some(ref mut fabric) = l2 {
                        fabric.set_rx_irq(false);
                    }
                }
            } else {
                core::hint::spin_loop();
            }
        }
    }
}

fn resolve_cmdline(ctx: &BootContext) -> &'static str {
    #[cfg(feature = "pvh")]
    if let Some(cmd) = ctx.cmdline
        && !cmd.is_empty()
    {
        return cmd;
    }
    let _ = ctx;
    option_env!("CHAOS_KV_CMDLINE").unwrap_or("")
}

chaos::entry!(ChaosKvModule);
