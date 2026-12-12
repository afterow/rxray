//! mKCP 传输，移植自 xray-core 的 `transport/internet/kcp`。
//!
//! 线上格式是 xray/xtaci 使用的 KCP 段布局：4 字节的
//! `conv/cmd/opt` 前缀，之后要么是数据头（18 B + 载荷），
//! 要么是 ack 列表（17 B + N×4），要么是仅命令头（16 B）。可靠性、
//! 窗口、RTO 估计以及 ping/pong 记账都
//! 与 `connection.go`、`sending.go`、`receiving.go` 一一对应。

use crate::util::lockok::LockOk;
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

pub const DATA_OVERHEAD: u32 = 18;

const CMD_ACK: u8 = 0;
const CMD_DATA: u8 = 1;
const CMD_TERMINATE: u8 = 2;
const CMD_PING: u8 = 3;

const OPT_CLOSE: u8 = 1;

#[derive(Debug, Clone)]
pub struct KcpConfig {
    pub mtu: u32,
    pub tti: u32,
    pub uplink: u32,
    pub downlink: u32,
    pub write_buffer: u32,
    /// 官方 `cwndMultiplier`：flushSending 里把 cwnd 乘上它（默认 1）。
    pub cwnd_multiplier: u32,
    pub congestion: bool,
}

impl Default for KcpConfig {
    fn default() -> Self {
        KcpConfig {
            mtu: 1350,
            tti: 50,
            uplink: 5,
            downlink: 20,
            write_buffer: 2 * 1024 * 1024,
            cwnd_multiplier: 1,
            congestion: false,
        }
    }
}

impl KcpConfig {
    fn mss(&self) -> u32 {
        self.mtu - DATA_OVERHEAD
    }
    fn sending_in_flight(&self) -> u32 {
        let size = self.uplink * 1024 * 1024 / self.mtu / (1000 / self.tti);
        size.max(8)
    }
    fn sending_buffer(&self) -> u32 {
        self.write_buffer / self.mtu
    }
    fn receiving_in_flight(&self) -> u32 {
        let size = self.downlink * 1024 * 1024 / self.mtu / (1000 / self.tti);
        size.max(8)
    }
}

/// 一个解析完成的段。
#[derive(Debug, Clone)]
pub enum Segment {
    Data {
        conv: u16,
        opt: u8,
        ts: u32,
        number: u32,
        sending_next: u32,
        payload: Vec<u8>,
    },
    Ack {
        conv: u16,
        opt: u8,
        receiving_window: u32,
        receiving_next: u32,
        timestamp: u32,
        numbers: Vec<u32>,
    },
    Cmd {
        conv: u16,
        cmd: u8,
        opt: u8,
        sending_next: u32,
        receiving_next: u32,
        peer_rto: u32,
    },
}

impl Segment {
    fn conv(&self) -> u16 {
        match self {
            Segment::Data { conv, .. } | Segment::Ack { conv, .. } | Segment::Cmd { conv, .. } => {
                *conv
            }
        }
    }
    fn is_close(&self) -> bool {
        let opt = match self {
            Segment::Data { opt, .. } | Segment::Ack { opt, .. } | Segment::Cmd { opt, .. } => *opt,
        };
        opt & OPT_CLOSE != 0
    }
}

fn put_u16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_be_bytes());
}
fn put_u32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_be_bytes());
}

fn serialize_data(
    conv: u16,
    opt: u8,
    ts: u32,
    number: u32,
    sending_next: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut b = Vec::with_capacity(18 + payload.len());
    put_u16(&mut b, conv);
    b.push(CMD_DATA);
    b.push(opt);
    put_u32(&mut b, ts);
    put_u32(&mut b, number);
    put_u32(&mut b, sending_next);
    put_u16(&mut b, payload.len() as u16);
    b.extend_from_slice(payload);
    b
}

fn serialize_ack(conv: u16, opt: u8, window: u32, next: u32, ts: u32, numbers: &[u32]) -> Vec<u8> {
    let mut b = Vec::with_capacity(17 + numbers.len() * 4);
    put_u16(&mut b, conv);
    b.push(CMD_ACK);
    b.push(opt);
    put_u32(&mut b, window);
    put_u32(&mut b, next);
    put_u32(&mut b, ts);
    b.push(numbers.len() as u8);
    for n in numbers {
        put_u32(&mut b, *n);
    }
    b
}

fn serialize_cmd(
    conv: u16,
    cmd: u8,
    opt: u8,
    sending_next: u32,
    receiving_next: u32,
    peer_rto: u32,
) -> Vec<u8> {
    let mut b = Vec::with_capacity(16);
    put_u16(&mut b, conv);
    b.push(cmd);
    b.push(opt);
    put_u32(&mut b, sending_next);
    put_u32(&mut b, receiving_next);
    put_u32(&mut b, peer_rto);
    b
}

/// 尽量从一个 UDP 数据报里解析出多个段。
pub fn parse_packet(buf: &[u8]) -> Vec<Segment> {
    let mut out = Vec::new();
    let mut rest = buf;
    while rest.len() >= 4 {
        let conv = u16::from_be_bytes([rest[0], rest[1]]);
        let cmd = rest[2];
        let opt = rest[3];
        rest = &rest[4..];
        match cmd {
            CMD_DATA => {
                if rest.len() < 14 {
                    break;
                }
                let ts = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
                let number = u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]);
                let sending_next = u32::from_be_bytes([rest[8], rest[9], rest[10], rest[11]]);
                let len = u16::from_be_bytes([rest[12], rest[13]]) as usize;
                if rest.len() < 14 + len {
                    break;
                }
                let payload = rest[14..14 + len].to_vec();
                rest = &rest[14 + len..];
                out.push(Segment::Data {
                    conv,
                    opt,
                    ts,
                    number,
                    sending_next,
                    payload,
                });
            }
            CMD_ACK => {
                if rest.len() < 13 {
                    break;
                }
                let window = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
                let next = u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]);
                let ts = u32::from_be_bytes([rest[8], rest[9], rest[10], rest[11]]);
                let count = rest[12] as usize;
                if rest.len() < 13 + count * 4 {
                    break;
                }
                let mut numbers = Vec::with_capacity(count);
                for i in 0..count {
                    let o = 13 + i * 4;
                    numbers.push(u32::from_be_bytes([
                        rest[o],
                        rest[o + 1],
                        rest[o + 2],
                        rest[o + 3],
                    ]));
                }
                rest = &rest[13 + count * 4..];
                out.push(Segment::Ack {
                    conv,
                    opt,
                    receiving_window: window,
                    receiving_next: next,
                    timestamp: ts,
                    numbers,
                });
            }
            _ => {
                if rest.len() < 12 {
                    break;
                }
                let sending_next = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
                let receiving_next = u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]);
                let peer_rto = u32::from_be_bytes([rest[8], rest[9], rest[10], rest[11]]);
                rest = &rest[12..];
                out.push(Segment::Cmd {
                    conv,
                    cmd,
                    opt,
                    sending_next,
                    receiving_next,
                    peer_rto,
                });
            }
        }
    }
    out
}

#[derive(Default)]
struct RoundTrip {
    variation: u32,
    srtt: u32,
    rto: u32,
    min_rtt: u32,
    updated: u32,
}

impl RoundTrip {
    fn new(tti: u32) -> Self {
        RoundTrip {
            rto: 100,
            min_rtt: tti,
            ..Default::default()
        }
    }

    fn update_peer_rto(&mut self, rto: u32, current: u32) {
        if current.wrapping_sub(self.updated) < 3000 {
            return;
        }
        self.updated = current;
        self.rto = rto;
    }

    fn update(&mut self, rtt: u32, current: u32) {
        if rtt > 0x7FFF_FFFF {
            return;
        }
        if self.srtt == 0 {
            self.srtt = rtt;
            self.variation = rtt / 2;
        } else {
            let mut delta = rtt.wrapping_sub(self.srtt);
            if self.srtt > rtt {
                delta = self.srtt - rtt;
            }
            // 用 u64 做中间运算：srtt/variation 接近 0x7FFF_FFFF 时 u32 会溢出。
            self.variation = ((3 * u64::from(self.variation) + u64::from(delta)) / 4) as u32;
            self.srtt = ((7 * u64::from(self.srtt) + u64::from(rtt)) / 8) as u32;
            if self.srtt < self.min_rtt {
                self.srtt = self.min_rtt;
            }
        }
        // 同上：大 rtt 样本下 4*variation 会撑破 u32，这里饱和处理后再走上限。
        let variation4 = self.variation.saturating_mul(4);
        let mut rto = if self.min_rtt < variation4 {
            self.srtt.saturating_add(variation4)
        } else {
            self.srtt.saturating_add(self.variation)
        };
        if rto > 10000 {
            rto = 10000;
        }
        self.rto = rto * 5 / 4;
        self.updated = current;
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Active,
    ReadyToClose,
    PeerClosed,
    Terminating,
    PeerTerminating,
    Terminated,
}

struct SendEntry {
    number: u32,
    payload: Vec<u8>,
    ts: u32,
    timeout: u32,
    transmit: u32,
}

struct Inner {
    conv: u16,
    cfg: KcpConfig,
    started: Instant,
    state: State,
    state_begin: u32,
    last_incoming: u32,
    last_ping: u32,

    // 发送侧
    send_window: Vec<SendEntry>,
    next_number: u32,
    first_unacked: u32,
    remote_next: u32,
    control_window: u32,
    window_size: u32,
    total_in_flight: u32,
    first_unacked_updated: bool,
    closed_write: bool,

    // 接收侧
    recv_window: HashMap<u32, Vec<u8>>,
    recv_next: u32,
    recv_size: u32,
    acks: Vec<(u32, u32, u32)>,
    acks_dirty: bool,

    roundtrip: RoundTrip,

    // 输出 + 读侧
    out: UnboundedSender<Vec<u8>>,
    down: UnboundedSender<Option<Vec<u8>>>,
}

impl Inner {
    fn elapsed(&self) -> u32 {
        self.started.elapsed().as_millis() as u32
    }

    fn emit(&self, seg: Vec<u8>) {
        let _ = self.out.send(seg);
    }

    fn ping(&mut self, current: u32, cmd: u8) {
        let opt = if self.state == State::ReadyToClose {
            OPT_CLOSE
        } else {
            0
        };
        let data = serialize_cmd(
            self.conv,
            cmd,
            opt,
            self.first_unacked,
            self.recv_next,
            self.roundtrip.rto,
        );
        self.emit(data);
        self.last_ping = current;
    }

    fn set_state(&mut self, state: State) {
        self.state = state;
        self.state_begin = self.elapsed();
        match state {
            State::ReadyToClose => {}
            State::PeerClosed => self.closed_write = true,
            State::Terminating => {
                self.closed_write = true;
            }
            State::PeerTerminating => self.closed_write = true,
            State::Terminated => {
                self.closed_write = true;
                let _ = self.down.send(None);
            }
            State::Active => {}
        }
    }

    // ---- 发送窗口 ----

    fn window_push(&mut self, number: u32, payload: Vec<u8>) {
        self.send_window.push(SendEntry {
            number,
            payload,
            ts: 0,
            timeout: 0,
            transmit: 0,
        });
    }

    fn window_len(&self) -> u32 {
        self.send_window.len() as u32
    }

    fn window_clear(&mut self, una: u32) {
        self.send_window.retain(|e| e.number >= una);
    }

    fn find_first_unacked(&mut self) {
        let first = self.first_unacked;
        let now = self
            .send_window
            .first()
            .map(|e| e.number)
            .unwrap_or(self.next_number);
        self.first_unacked = now;
        if first != now {
            self.first_unacked_updated = true;
        }
    }

    fn window_remove(&mut self, number: u32) -> bool {
        if let Some(pos) = self.send_window.iter().position(|e| e.number == number) {
            self.send_window.remove(pos);
            if self.total_in_flight > 0 {
                self.total_in_flight -= 1;
            }
            true
        } else {
            false
        }
    }

    fn handle_fast_ack(&mut self, number: u32, rto: u32) {
        for e in self.send_window.iter_mut() {
            if e.number == number {
                continue;
            }
            if number.wrapping_sub(e.number) > 0x7FFF_FFFF {
                break;
            }
            if e.transmit > 0 && e.timeout > rto / 3 {
                e.timeout -= rto / 3;
            }
        }
    }

    fn flush_sending(&mut self, current: u32) {
        // 官方 `SendingWorker.Flush`：cwnd 先按 in-flight 与差额取小，再无条件受
        // controlWindow 限制，最后乘 cwndMultiplier。
        let base = self.cfg.sending_in_flight();
        let diff = self.remote_next.wrapping_sub(self.first_unacked);
        let mut cwnd = if base > diff { diff } else { base };
        if cwnd > self.control_window {
            cwnd = self.control_window;
        }
        cwnd = cwnd.saturating_mul(self.cfg.cwnd_multiplier.max(1));
        let rto = self.roundtrip.rto;

        let mut lost = 0u32;
        let mut in_flight = 0u32;
        let mut payloads: Vec<Vec<u8>> = Vec::new();
        let conv = self.conv;
        let state = self.state;
        for e in self.send_window.iter_mut() {
            let expired = current.wrapping_sub(e.timeout) < 0x7FFF_FFFF;
            if !expired {
                continue;
            }
            if e.transmit == 0 {
                self.total_in_flight += 1;
            } else {
                lost += 1;
            }
            e.timeout = current.wrapping_add(rto);
            e.ts = current;
            e.transmit += 1;
            let opt = if state == State::ReadyToClose {
                OPT_CLOSE
            } else {
                0
            };
            let seg = serialize_data(conv, opt, e.ts, e.number, self.first_unacked, &e.payload);
            payloads.push(seg);
            in_flight += 1;
            if in_flight >= cwnd {
                break;
            }
        }
        for p in payloads {
            self.emit(p);
        }
        if in_flight > 0 && self.total_in_flight != 0 {
            let rate = lost * 100 / self.total_in_flight;
            self.on_packet_loss(rate);
        }
        self.first_unacked_updated = false;
    }

    fn on_packet_loss(&mut self, loss_rate: u32) {
        if self.roundtrip.rto == 0 {
            return;
        }
        if loss_rate >= 15 {
            self.control_window = 3 * self.control_window / 4;
        } else if loss_rate <= 5 {
            self.control_window += self.control_window / 4;
        }
        self.control_window = self.control_window.max(16);
        let limit = 2 * self.cfg.sending_in_flight();
        if self.control_window > limit {
            self.control_window = limit;
        }
    }

    // ---- 接收 + ack 列表 ----

    fn acks_clear(&mut self, una: u32) {
        let before = self.acks.len();
        self.acks.retain(|(n, _, _)| *n >= una);
        if self.acks.len() != before {
            self.acks_dirty = true;
        }
    }

    fn flush_acks(&mut self, current: u32) {
        let rto = self.roundtrip.rto;
        let limit = ((self.cfg.mss() + DATA_OVERHEAD).saturating_sub(17) / 4).max(1) as usize;
        let mut chunks: Vec<Vec<u32>> = Vec::new();
        let mut cur: Vec<u32> = Vec::new();
        let mut ts: u32 = 0;
        for (number, timestamp, next_flush) in self.acks.iter_mut() {
            if *next_flush > current {
                continue;
            }
            cur.push(*number);
            ts = *timestamp;
            let mut timeout = rto / 2;
            if timeout < 20 {
                timeout = 20;
            }
            *next_flush = current.wrapping_add(timeout);
            if cur.len() >= limit {
                chunks.push(std::mem::take(&mut cur));
            }
        }
        if self.acks_dirty {
            self.acks_dirty = false;
        }
        let conv = self.conv;
        let window = self.recv_next.wrapping_add(self.recv_size);
        let next = self.recv_next;
        let opt = if self.state == State::ReadyToClose {
            OPT_CLOSE
        } else {
            0
        };
        for c in chunks {
            let seg = serialize_ack(conv, opt, window, next, ts, &c);
            self.emit(seg);
        }
    }

    fn flush(&mut self) {
        let current = self.elapsed();
        if self.state == State::Terminated {
            return;
        }
        // 官方 `Connection.flush`：Active 下 30s 无入包直接 Close（终止）。
        if self.state == State::Active && current.wrapping_sub(self.last_incoming) >= 30000 {
            self.set_state(State::Terminated);
            return;
        }
        // 官方：ReadyToClose 且发送窗口已空 → 立刻进入 Terminating（不等 15s 兜底）。
        if self.state == State::ReadyToClose && self.send_window.is_empty() {
            self.set_state(State::Terminating);
        }
        // 半关闭的对端会让会话一直存活到对端终止；
        // 空闲会话在下面回收。
        if matches!(
            self.state,
            State::ReadyToClose | State::PeerClosed | State::PeerTerminating
        ) && current.wrapping_sub(self.last_incoming) >= 60000
        {
            self.set_state(State::Terminated);
        }
        if self.state == State::Terminating {
            self.ping(current, CMD_TERMINATE);
            if current.wrapping_sub(self.state_begin) > 8000 {
                self.set_state(State::Terminated);
            }
            return;
        }
        if self.state == State::PeerTerminating && current.wrapping_sub(self.state_begin) > 4000 {
            self.set_state(State::Terminating);
        }
        if self.state == State::ReadyToClose && current.wrapping_sub(self.state_begin) > 15000 {
            self.set_state(State::Terminating);
        }

        self.flush_acks(current);
        self.flush_sending(current);

        if current.wrapping_sub(self.last_ping) >= 3000 {
            self.ping(current, CMD_PING);
        }
    }

    fn input(&mut self, segments: Vec<Segment>) {
        let current = self.elapsed();
        self.last_incoming = current;
        for seg in segments {
            if seg.conv() != self.conv {
                continue;
            }
            if seg.is_close() {
                match self.state {
                    State::ReadyToClose => self.set_state(State::Terminating),
                    State::Active => self.set_state(State::PeerClosed),
                    _ => {}
                }
            }
            match seg {
                Segment::Data {
                    opt: _,
                    ts,
                    number,
                    sending_next,
                    payload,
                    ..
                } => {
                    let idx = number.wrapping_sub(self.recv_next);
                    if idx >= self.recv_size {
                        continue;
                    }
                    self.acks_clear(sending_next);
                    self.acks.push((number, ts, 0));
                    self.acks_dirty = true;
                    self.recv_window.entry(number).or_insert(payload);
                    // 排空连续数据
                    while let Some(p) = self.recv_window.remove(&self.recv_next) {
                        self.recv_next += 1;
                        let _ = self.down.send(Some(p));
                    }
                }
                Segment::Ack {
                    opt: _,
                    receiving_window,
                    receiving_next,
                    timestamp,
                    numbers,
                    ..
                } => {
                    if self.remote_next < receiving_window {
                        self.remote_next = receiving_window;
                    }
                    self.window_clear(receiving_next);
                    self.find_first_unacked();
                    if numbers.is_empty() {
                        continue;
                    }
                    let mut maxack = 0u32;
                    let mut maxack_removed = false;
                    for n in numbers {
                        let removed = self.window_remove(n);
                        if maxack < n {
                            maxack = n;
                            maxack_removed = removed;
                        }
                    }
                    if maxack_removed {
                        self.handle_fast_ack(maxack, self.roundtrip.rto);
                        if current.wrapping_sub(timestamp) < 10000 {
                            self.roundtrip
                                .update(current.wrapping_sub(timestamp), current);
                        }
                    }
                }
                Segment::Cmd {
                    cmd,
                    sending_next,
                    receiving_next,
                    peer_rto,
                    ..
                } => {
                    if cmd == CMD_TERMINATE {
                        match self.state {
                            State::Active | State::PeerClosed => {
                                self.set_state(State::PeerTerminating)
                            }
                            State::ReadyToClose => self.set_state(State::Terminating),
                            State::Terminating => self.set_state(State::Terminated),
                            _ => {}
                        }
                    }
                    self.window_clear(receiving_next);
                    self.find_first_unacked();
                    self.acks_clear(sending_next);
                    self.roundtrip.update_peer_rto(peer_rto, current);
                }
            }
        }
    }
}

/// conn 与其 stream 外观共享的读侧。
type DownRx = Arc<tokio::sync::Mutex<UnboundedReceiver<Option<Vec<u8>>>>>;

/// 一个活跃的 KCP 会话（绑定一个 UDP 四元组）。
pub struct KcpConn {
    inner: Arc<Mutex<Inner>>,
    down: DownRx,
}

impl KcpConn {
    fn new(
        conv: u16,
        cfg: KcpConfig,
        out: UnboundedSender<Vec<u8>>,
    ) -> (Arc<KcpConn>, UnboundedSender<Segment>) {
        let (down_tx, down_rx) = unbounded_channel();
        let inner = Inner {
            conv,
            cfg: cfg.clone(),
            started: Instant::now(),
            state: State::Active,
            state_begin: 0,
            last_incoming: 0,
            last_ping: 0,
            send_window: Vec::new(),
            next_number: 0,
            first_unacked: 0,
            remote_next: 32,
            control_window: cfg.sending_in_flight(),
            window_size: cfg.sending_buffer(),
            total_in_flight: 0,
            first_unacked_updated: false,
            closed_write: false,
            recv_window: HashMap::new(),
            recv_next: 0,
            recv_size: cfg.receiving_in_flight(),
            acks: Vec::new(),
            acks_dirty: false,
            roundtrip: RoundTrip::new(cfg.tti),
            out,
            down: down_tx,
        };
        let conn = Arc::new(KcpConn {
            inner: Arc::new(Mutex::new(inner)),
            down: Arc::new(tokio::sync::Mutex::new(down_rx)),
        });
        let (seg_tx, mut seg_rx) = unbounded_channel::<Segment>();
        let c = conn.clone();
        tokio::spawn(async move {
            while let Some(seg) = seg_rx.recv().await {
                let mut inner = c.inner.lock_ok();
                inner.input(vec![seg]);
            }
        });
        (conn, seg_tx)
    }

    /// 启动周期性 flush 定时器（TTI 节拍）。
    pub fn spawn_driver(self: &Arc<Self>, tti: u32) {
        let c = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(tti as u64));
            loop {
                ticker.tick().await;
                let terminated = {
                    let mut inner = c.inner.lock_ok();
                    inner.flush();
                    inner.state == State::Terminated
                };
                if terminated {
                    break;
                }
            }
        });
    }

    pub fn feed(&self, segments: Vec<Segment>) {
        let mut inner = self.inner.lock_ok();
        inner.input(segments);
    }

    fn write_payload(&self, data: &[u8]) -> io::Result<usize> {
        let mss = self.inner.lock_ok().cfg.mss() as usize;
        let mut sent = 0usize;
        while sent < data.len() {
            let end = (sent + mss).min(data.len());
            let chunk = data[sent..end].to_vec();
            let mut attempts = 0u8;
            loop {
                let mut inner = self.inner.lock_ok();
                if !inner.closed_write && (inner.window_len() <= inner.window_size || attempts >= 8)
                {
                    let number = inner.next_number;
                    inner.next_number += 1;
                    inner.window_push(number, chunk.clone());
                    break;
                }
                inner.flush();
                drop(inner);
                attempts += 1;
            }
            sent = end;
        }
        self.inner.lock_ok().flush();
        Ok(data.len())
    }

    fn close_write(&self) {
        // xray 的 kcp 跑在仍然期望上行结束后还有下行的协议里，
        // 所以这里是*半*关闭：标记写侧关闭
        // （之后数据会带上 OPT_CLOSE），并保持会话可读到
        // 对端终止或转为空闲。
        let mut inner = self.inner.lock_ok();
        inner.closed_write = true;
        inner.flush();
        if inner.state == State::Active {
            inner.set_state(State::ReadyToClose);
        }
    }
}

impl Drop for KcpConn {
    fn drop(&mut self) {
        if let Ok(inner) = self.inner.lock() {
            if inner.state != State::Terminated {
                let current = inner.elapsed();
                let conv = inner.conv;
                let sn = inner.first_unacked;
                let rcv = inner.recv_next;
                let rto = inner.roundtrip.rto;
                // 发一次终止就够：重复会让对端丢弃
                // 最后一个 ACK 序号仍允许在途的数据。
                let _ = inner
                    .out
                    .send(serialize_cmd(conv, CMD_TERMINATE, 0, sn, rcv, rto));
                let _ = current;
            }
        }
    }
}

/// 交给 vless 层的 AsyncRead/AsyncWrite 外观。
pub struct KcpStream {
    conn: Arc<KcpConn>,
    down: DownRx,
    current: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl KcpStream {
    pub fn new(conn: Arc<KcpConn>) -> Self {
        let down = conn.down.clone();
        KcpStream {
            conn,
            down,
            current: Vec::new(),
            pos: 0,
            eof: false,
        }
    }
}

impl AsyncRead for KcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        loop {
            if me.pos < me.current.len() {
                let n = (me.current.len() - me.pos).min(buf.remaining());
                buf.put_slice(&me.current[me.pos..me.pos + n]);
                me.pos += n;
                return Poll::Ready(Ok(()));
            }
            if me.eof {
                return Poll::Ready(Ok(()));
            }
            let mut down = match me.down.try_lock() {
                Ok(g) => g,
                Err(_) => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
            };
            match down.poll_recv(cx) {
                Poll::Ready(Some(Some(data))) => {
                    me.current = data;
                    me.pos = 0;
                    continue;
                }
                Poll::Ready(Some(None)) | Poll::Ready(None) => {
                    me.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for KcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.conn.write_payload(buf) {
            Ok(n) => Poll::Ready(Ok(n)),
            Err(e) => Poll::Ready(Err(e)),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        {
            let mut inner = self.conn.inner.lock_ok();
            inner.flush();
            if inner.send_window.is_empty() {
                return Poll::Ready(Ok(()));
            }
        }
        // 数据还有未确认的。此时丢弃连接会发出
        // TERMINATE 让对端丢掉这些数据，因此要一直轮询到
        // 对端的 ACK 把发送窗口排空。
        let waker = cx.waker().clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(2)).await;
            waker.wake();
        });
        Poll::Pending
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        {
            let mut inner = self.conn.inner.lock_ok();
            inner.flush();
            if !inner.send_window.is_empty() {
                let waker = cx.waker().clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    waker.wake();
                });
                return Poll::Pending;
            }
        }
        self.conn.close_write();
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------------
// 套接字胶水层：拨号（客户端）与监听（服务端）
// ---------------------------------------------------------------------------

/// mKCP 的底层 UDP socket：没挂 `finalmask.udp` 时是裸 tokio socket，
/// 挂了（xdns / salamander / …）就是逐层包出来的 `AsyncUdpSocket`。
enum UdpSock {
    Plain(tokio::net::UdpSocket),
    Masked(Arc<dyn quinn::AsyncUdpSocket>),
}

impl UdpSock {
    async fn send_to(&self, data: &[u8], dest: std::net::SocketAddr) -> io::Result<()> {
        match self {
            UdpSock::Plain(s) => s.send_to(data, dest).await.map(|_| ()),
            UdpSock::Masked(s) => {
                let t = quinn::udp::Transmit {
                    destination: dest,
                    ecn: None,
                    contents: data,
                    segment_size: None,
                    src_ip: None,
                };
                // 裸 socket 刚绑定时 `try_send` 可能是 WouldBlock，让出后重试（quinn 同做法）。
                for _ in 0..50 {
                    match s.try_send(&t) {
                        Ok(()) => return Ok(()),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            tokio::time::sleep(std::time::Duration::from_millis(2)).await
                        }
                        Err(e) => return Err(e),
                    }
                }
                Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "kcp finalmask socket: try_send kept returning WouldBlock",
                ))
            }
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, std::net::SocketAddr)> {
        match self {
            UdpSock::Plain(s) => s.recv_from(buf).await,
            UdpSock::Masked(s) => {
                let mut meta = [quinn::udp::RecvMeta::default()];
                let mut bufs = [std::io::IoSliceMut::new(buf)];
                std::future::poll_fn(move |cx| {
                    let poll = s.poll_recv(cx, &mut bufs, &mut meta);
                    poll.map(|r| r.map(|n| (if n == 0 { 0 } else { meta[0].len }, meta[0].addr)))
                })
                .await
            }
        }
    }
}

/// 裸 tokio socket 与 `finalmask.udp` 链二选一：空链走裸 socket（保留原行为）。
async fn bind_sock(
    local: std::net::SocketAddr,
    layers: &[crate::transport::finalmask_udp::UdpLayer],
    is_client: bool,
    dest: crate::transport::finalmask_udp::WrapDest,
) -> io::Result<Arc<UdpSock>> {
    if layers.is_empty() {
        return Ok(Arc::new(UdpSock::Plain(
            tokio::net::UdpSocket::bind(local).await?,
        )));
    }
    let raw = crate::transport::finalmask_udp::PlainUdpSocket::bind(local)?;
    let wrapped =
        crate::transport::finalmask_udp::wrap_layers(raw, layers, is_client, dest).await?;
    Ok(Arc::new(UdpSock::Masked(wrapped)))
}

/// 用新的会话 id 向 `addr` 拨一条 mKCP 会话。
pub async fn connect(
    addr: std::net::SocketAddr,
    cfg: KcpConfig,
    via: Option<std::net::IpAddr>,
    layers: &[crate::transport::finalmask_udp::UdpLayer],
) -> io::Result<KcpStream> {
    // `sendThrough` 给了源地址就绑它，否则按目标族绑通配地址（官方 `KCPConn` 走
    // `net.ListenUDP(laddr)`，`laddr` 就是 outbound 的 `LocalAddr`）。
    let bind = match via {
        Some(ip) => std::net::SocketAddr::new(ip, 0),
        None => crate::send_through::wildcard_for(addr),
    };
    let sock = bind_sock(
        bind,
        layers,
        true,
        crate::transport::finalmask_udp::WrapDest {
            ip: Some(addr.ip()),
            is_domain: false,
        },
    )
    .await?;
    let (out_tx, mut out_rx) = unbounded_channel::<Vec<u8>>();
    let writer_sock = sock.clone();
    tokio::spawn(async move {
        while let Some(data) = out_rx.recv().await {
            let _ = writer_sock.send_to(&data, addr).await;
        }
    });

    let conv: u16 = rand::random();
    let (conn, _) = KcpConn::new(conv, cfg.clone(), out_tx);
    conn.spawn_driver(cfg.tti);

    let reader_conn = conn.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((n, _)) = sock.recv_from(&mut buf).await {
            reader_conn.feed(parse_packet(&buf[..n]));
        }
    });

    Ok(KcpStream::new(conn))
}

/// 在 `addr` 上监听，并把每个新会话交给 `handler`。
pub async fn serve<F, Fut>(
    addr: std::net::SocketAddr,
    cfg: KcpConfig,
    layers: &[crate::transport::finalmask_udp::UdpLayer],
    handler: F,
) -> io::Result<()>
where
    F: Fn(KcpStream, std::net::SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let sock = bind_sock(
        addr,
        layers,
        false,
        crate::transport::finalmask_udp::WrapDest {
            ip: None,
            is_domain: false,
        },
    )
    .await?;
    let handler = Arc::new(handler);
    let mut sessions: HashMap<(std::net::SocketAddr, u16), Arc<KcpConn>> = HashMap::new();
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(_) => break,
        };
        let segments = parse_packet(&buf[..n]);
        let Some(first) = segments.first() else {
            continue;
        };
        let conv = first.conv();
        if let Segment::Cmd {
            cmd: CMD_TERMINATE, ..
        } = first
        {
            if !sessions.contains_key(&(peer, conv)) {
                continue;
            }
        }
        let key = (peer, conv);
        let conn = sessions.entry(key).or_insert_with(|| {
            let (out_tx, mut out_rx) = unbounded_channel::<Vec<u8>>();
            let s = sock.clone();
            tokio::spawn(async move {
                while let Some(data) = out_rx.recv().await {
                    let _ = s.send_to(&data, peer).await;
                }
            });
            let (conn, _) = KcpConn::new(conv, cfg.clone(), out_tx);
            conn.spawn_driver(cfg.tti);
            let h = handler.clone();
            let c = conn.clone();
            let peer = key.0;
            tokio::spawn(async move {
                h(KcpStream::new(c.clone()), peer).await;
            });
            conn
        });
        conn.feed(segments);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segment_round_trip() {
        let data = serialize_data(7, 0, 11, 42, 40, b"hello kcp");
        let segs = parse_packet(&data);
        match &segs[0] {
            Segment::Data {
                conv,
                ts,
                number,
                sending_next,
                payload,
                ..
            } => {
                assert_eq!(*conv, 7);
                assert_eq!(*ts, 11);
                assert_eq!(*number, 42);
                assert_eq!(*sending_next, 40);
                assert_eq!(payload.as_slice(), b"hello kcp");
            }
            other => panic!("expected data segment, got {other:?}"),
        }
        assert_eq!(data.len(), (18 + 9) as usize);

        let ack = serialize_ack(7, 1, 40, 43, 9, &[40, 41, 42]);
        let segs = parse_packet(&ack);
        match &segs[0] {
            Segment::Ack {
                conv,
                opt,
                receiving_window,
                receiving_next,
                numbers,
                ..
            } => {
                assert_eq!(*conv, 7);
                assert_eq!(*opt, 1);
                assert_eq!(*receiving_window, 40);
                assert_eq!(*receiving_next, 43);
                assert_eq!(numbers, &vec![40, 41, 42]);
            }
            other => panic!("expected ack segment, got {other:?}"),
        }
        assert_eq!(ack.len(), 17 + 12);

        let cmd = serialize_cmd(9, CMD_PING, 0, 5, 6, 120);
        let segs = parse_packet(&cmd);
        match &segs[0] {
            Segment::Cmd {
                conv,
                cmd,
                sending_next,
                receiving_next,
                peer_rto,
                ..
            } => {
                assert_eq!(*conv, 9);
                assert_eq!(*cmd, CMD_PING);
                assert_eq!(*sending_next, 5);
                assert_eq!(*receiving_next, 6);
                assert_eq!(*peer_rto, 120);
            }
            other => panic!("expected cmd segment, got {other:?}"),
        }
        assert_eq!(cmd.len(), 16);
    }

    #[test]
    fn batches_parse_back_to_back() {
        let mut buf = serialize_data(3, 0, 1, 0, 0, b"a");
        buf.extend(serialize_data(3, 0, 2, 1, 1, b"bb"));
        let segs = parse_packet(&buf);
        assert_eq!(segs.len(), 2);
    }

    #[test]
    fn config_defaults_and_derived_sizes() {
        let c = KcpConfig::default();
        assert_eq!(c.mtu, 1350);
        assert_eq!(c.tti, 50);
        assert_eq!(c.uplink, 5);
        assert_eq!(c.downlink, 20);
        assert_eq!(c.write_buffer, 2 * 1024 * 1024);
        assert_eq!(c.cwnd_multiplier, 1);
        assert!(!c.congestion);

        assert_eq!(c.mss(), 1350 - DATA_OVERHEAD);
        // 5MB/s / 1350 / 20 包每毫秒 ≈ 194，向上取整有余量。
        assert_eq!(c.sending_in_flight(), 5 * 1024 * 1024 / 1350 / 20);
        assert_eq!(c.receiving_in_flight(), 20 * 1024 * 1024 / 1350 / 20);
        assert_eq!(c.sending_buffer(), 2 * 1024 * 1024 / 1350);

        // 极低带宽也有下限 8。
        let tiny = KcpConfig {
            uplink: 0,
            downlink: 0,
            ..KcpConfig::default()
        };
        assert_eq!(tiny.sending_in_flight(), 8);
        assert_eq!(tiny.receiving_in_flight(), 8);
    }

    #[test]
    fn parse_packet_handles_empty_and_truncated() {
        assert!(parse_packet(&[]).is_empty());
        assert!(parse_packet(&[0, 1, 2]).is_empty(), "不足 4 字节头部");

        // DATA 头 4 字节后剩 13 字节（差 1 字节够 14）→ 不产出。
        let mut data = serialize_data(1, 0, 0, 0, 0, b"x");
        data.truncate(4 + 13);
        assert!(parse_packet(&data).is_empty());

        // DATA 声明长度大于实际负载 → 整段丢弃。
        let mut data = serialize_data(1, 0, 0, 0, 0, b"abcdef");
        data.pop();
        assert!(parse_packet(&data).is_empty());

        // ACK 声明 3 个序号但只剩 2 个 → 丢弃。
        let mut ack = serialize_ack(1, 0, 1, 1, 1, &[1, 2, 3]);
        ack.truncate(ack.len() - 4);
        assert!(parse_packet(&ack).is_empty());

        // CMD 头 4 字节后不足 12 字节 → 丢弃。
        let mut cmd = serialize_cmd(1, CMD_PING, 0, 1, 2, 3);
        cmd.truncate(4 + 11);
        assert!(parse_packet(&cmd).is_empty());
    }

    #[test]
    fn parse_packet_stops_at_partial_tail() {
        // 两个完整 DATA + 半个 DATA：只返回前两个。
        let mut buf = serialize_data(5, 0, 1, 0, 0, b"a");
        buf.extend(serialize_data(5, 0, 2, 1, 1, b"bb"));
        let tail = serialize_data(5, 0, 3, 2, 2, b"ccc");
        buf.extend_from_slice(&tail[..tail.len() - 1]);
        let segs = parse_packet(&buf);
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[1].conv(), 5);
    }

    #[test]
    fn segment_conv_and_close_flag() {
        let d = Segment::Data {
            conv: 11,
            opt: OPT_CLOSE,
            ts: 0,
            number: 0,
            sending_next: 0,
            payload: vec![],
        };
        assert_eq!(d.conv(), 11);
        assert!(d.is_close());

        let a = Segment::Ack {
            conv: 12,
            opt: 0,
            receiving_window: 0,
            receiving_next: 0,
            timestamp: 0,
            numbers: vec![],
        };
        assert_eq!(a.conv(), 12);
        assert!(!a.is_close());

        let c = Segment::Cmd {
            conv: 13,
            cmd: CMD_TERMINATE,
            opt: OPT_CLOSE | 0x10,
            sending_next: 0,
            receiving_next: 0,
            peer_rto: 0,
        };
        assert_eq!(c.conv(), 13);
        assert!(c.is_close(), "opt 其它位不应影响 close 判断");
    }

    #[test]
    fn round_trip_first_sample_sets_baseline() {
        let mut rt = RoundTrip::new(10);
        assert_eq!(rt.rto, 100);
        assert_eq!(rt.min_rtt, 10);
        rt.update(50, 1000);
        assert_eq!(rt.srtt, 50);
        assert_eq!(rt.variation, 25);
        // min_rtt(10) < 4*var(100) → srtt + 4*var = 150，再 *5/4。
        assert_eq!(rt.rto, 187);
        assert_eq!(rt.updated, 1000);
    }

    #[test]
    fn round_trip_smooths_and_floors_at_min_rtt() {
        let mut rt = RoundTrip::new(100);
        rt.update(50, 0);
        assert_eq!(rt.srtt, 50, "首个样本直接取 rtt");
        rt.update(10, 10);
        // (7*50+10)/8 = 45 → 低于 min_rtt(100) 被抬回。
        assert_eq!(rt.srtt, 100);
        // variation = (3*(50/2) + |10-50|)/4 = (75+40)/4 = 28。
        assert_eq!(rt.variation, 28);

        // rtt 超过 0x7FFF_FFFF 的样本直接忽略。
        let before = (rt.srtt, rt.variation, rt.rto);
        rt.update(u32::MAX, 20);
        assert_eq!((rt.srtt, rt.variation, rt.rto), before);
    }

    #[test]
    fn round_trip_rto_capped() {
        let mut rt = RoundTrip::new(1);
        rt.update(0x7FFF_FFFF, 0);
        assert_eq!(rt.srtt, 0x7FFF_FFFF);
        assert_eq!(rt.variation, 0x7FFF_FFFF / 2);
        // 4*variation 溢出 u32，饱和后仍会被 10000 上限压住，再 *5/4。
        assert_eq!(rt.rto, 12_500);
    }

    #[test]
    fn peer_rto_update_is_rate_limited() {
        let mut rt = RoundTrip::new(50);
        // current - updated < 3000 时忽略。
        rt.update_peer_rto(999, 2999);
        assert_eq!(rt.rto, 100);
        assert_eq!(rt.updated, 0);
        // 满 3000 才采纳。
        rt.update_peer_rto(777, 3000);
        assert_eq!(rt.rto, 777);
        assert_eq!(rt.updated, 3000);
        // 之后 2999ms 内的更新再次被忽略。
        rt.update_peer_rto(555, 5999);
        assert_eq!(rt.rto, 777);
        rt.update_peer_rto(555, 6000);
        assert_eq!(rt.rto, 555);
    }

    #[tokio::test]
    async fn inner_send_window_push_clear_remove_and_first_unacked() {
        let (out_tx, _out_rx) = unbounded_channel::<Vec<u8>>();
        let (conn, _seg_tx) = KcpConn::new(1, KcpConfig::default(), out_tx);
        let mut inner = conn.inner.lock_ok();

        // push 后窗口长度增长。
        inner.window_push(10, b"a".to_vec());
        inner.window_push(11, b"b".to_vec());
        assert_eq!(inner.window_len(), 2);

        // clear(una=11) 保留 number >= 11 的段。
        inner.window_clear(11);
        assert_eq!(inner.window_len(), 1);
        assert_eq!(inner.send_window[0].number, 11);

        // remove 命中返回 true 并移除，重复删除返回 false。
        assert!(inner.window_remove(11));
        assert!(!inner.window_remove(11));
        assert_eq!(inner.window_len(), 0);

        // find_first_unacked 取窗口首段序号并置更新标志。
        inner.window_push(20, vec![]);
        inner.window_push(21, vec![]);
        inner.first_unacked = 99;
        inner.first_unacked_updated = false;
        inner.find_first_unacked();
        assert_eq!(inner.first_unacked, 20);
        assert!(inner.first_unacked_updated);

        // 空窗口回退到 next_number。
        inner.window_clear(u32::MAX);
        inner.first_unacked = 99;
        inner.find_first_unacked();
        assert_eq!(inner.first_unacked, inner.next_number);
    }

    #[tokio::test]
    async fn inner_packet_loss_control_window_and_acks() {
        let (out_tx, _out_rx) = unbounded_channel::<Vec<u8>>();
        let (conn, _seg_tx) = KcpConn::new(2, KcpConfig::default(), out_tx);
        let mut inner = conn.inner.lock_ok();

        // 高丢包（>=15%）：控制窗口收缩到 3/4，且有 16 下限。
        inner.control_window = 100;
        inner.on_packet_loss(15);
        assert_eq!(inner.control_window, 75);
        inner.control_window = 16;
        inner.on_packet_loss(100);
        assert_eq!(inner.control_window, 16);

        // 低丢包（<=5%）：控制窗口增长 1/4。
        inner.control_window = 100;
        inner.on_packet_loss(0);
        assert_eq!(inner.control_window, 125);

        // 增长受 2 * sending_in_flight 上限压住。
        let limit = 2 * inner.cfg.sending_in_flight();
        inner.control_window = limit + 1000;
        inner.on_packet_loss(0);
        assert_eq!(inner.control_window, limit);

        // acks_clear 保留 n >= una 并置脏标记。
        inner.acks = vec![(1, 0, 0), (2, 0, 0), (3, 0, 0)];
        inner.acks_dirty = false;
        inner.acks_clear(2);
        assert_eq!(inner.acks.len(), 2);
        assert_eq!(inner.acks[0].0, 2);
        assert!(inner.acks_dirty);

        // 无条目被清除时不重复置脏。
        inner.acks_dirty = false;
        inner.acks_clear(0);
        assert!(!inner.acks_dirty);
    }
}
