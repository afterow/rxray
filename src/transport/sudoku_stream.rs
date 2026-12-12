//! 官方 `transport/internet/finalmask/sudoku` 的 **TCP 侧**（批次36）。
//!
//! 与 UDP 侧（每个 datagram 无状态）不同，TCP 是一个连续字节流：
//! * 上行（客户端写 / 服务端读）用 **classic** 编码：每个明文字节查表得到 4 个提示字符，
//!   表索引 `tableIndex` 随字节递增、跨整条连接延续，4 个提示字符的排列、以及每字符前的
//!   padding 都是随机的；
//! * 下行（服务端写 / 客户端读）用 **packed** 编码：把明文字节流按 6 bit 一组切成
//!   「组值」，每组用一个提示字符表示，因此下行明显更短；尾部不足 6 bit 时左移补齐成一组，
//!   再追加一个 `padMarker` 表示「组边界重置」，接收端见到 `padMarker` 就把 bit 缓冲清零。
//!
//! 方向是**非对称**的：官方 `Config.WrapConnClient` 取 `reader=packed / writer=classic`，
//! `WrapConnServer` 取 `reader=classic / writer=packed`。少了 packed 这一半就无法与官方互通。

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::sudoku::{Layout, Table};

/// 一条 TCP 连接的 sudoku 配置（表已构建好，跨连接复用 `Arc`）。
#[derive(Clone)]
pub struct SudokuStreamCfg {
    pub tables: Arc<Vec<Table>>,
    pub padding: (u8, u8),
    /// `true` = 本端是客户端（写 classic、读 packed）；`false` = 服务端（相反）。
    pub client: bool,
}

struct ClassicEncoder {
    tables: Arc<Vec<Table>>,
    padding_chance: u8,
    table_index: usize,
}

impl ClassicEncoder {
    /// 官方 `codec.encode`：每个字节 → （可选 padding）+ 4 个提示字符（随机排列）。
    fn encode(&mut self, input: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(input.len() * 6 + 8);
        if input.is_empty() {
            return Ok(out);
        }
        use rand::Rng as _;
        let mut rng = rand::thread_rng();
        for &b in input {
            let t = match self.tables.is_empty() {
                true => return Err("sudoku table set missing".into()),
                false => &self.tables[self.table_index % self.tables.len()],
            };
            if should_pad(&mut rng, self.padding_chance) {
                out.push(random_padding(&mut rng, t.layout()));
            }
            let cands = t.encode_candidates(b);
            if cands.is_empty() {
                return Err(format!("sudoku encode table missing for byte {}", b));
            }
            let hints = cands[rng.gen_range(0..cands.len())];
            let perm = crate::sudoku::PERM4[rng.gen_range(0..crate::sudoku::PERM4.len())];
            for idx in perm {
                if should_pad(&mut rng, self.padding_chance) {
                    out.push(random_padding(&mut rng, t.layout()));
                }
                out.push(hints[idx as usize]);
            }
            self.table_index += 1;
        }
        if should_pad(&mut rng, self.padding_chance) {
            if let Some(t) = self.tables.get(self.table_index % self.tables.len().max(1)) {
                out.push(random_padding(&mut rng, t.layout()));
            }
        }
        Ok(out)
    }
}

struct PackedEncoder {
    layouts: Vec<Layout>,
    padding_chance: u8,
    group_index: usize,
}

impl PackedEncoder {
    /// 官方 `packedEncoder.encode`。
    fn encode(&mut self, p: &[u8]) -> Vec<u8> {
        let mut rng = rand::thread_rng();
        let mut out = Vec::with_capacity(p.len() * 2 + 8);
        let mut bit_buf: u64 = 0;
        let mut bit_count: u32 = 0;

        for &b in p {
            bit_buf = (bit_buf << 8) | b as u64;
            bit_count += 8;
            while bit_count >= 6 {
                bit_count -= 6;
                let layout = &self.layouts[self.group_index % self.layouts.len()];
                let group = ((bit_buf >> bit_count) & 0x3f) as u8;
                maybe_pad(&mut rng, self.padding_chance, layout, &mut out);
                out.push(layout.encode_group(group));
                self.group_index += 1;
                if bit_count > 0 {
                    bit_buf &= (1u64 << bit_count) - 1;
                } else {
                    bit_buf = 0;
                }
            }
        }

        if bit_count > 0 {
            let layout = &self.layouts[self.group_index % self.layouts.len()];
            let group = ((bit_buf << (6 - bit_count)) & 0x3f) as u8;
            maybe_pad(&mut rng, self.padding_chance, layout, &mut out);
            out.push(layout.encode_group(group));
            self.group_index += 1;
            let next = &self.layouts[self.group_index % self.layouts.len()];
            out.push(next.pad_marker());
        }

        let layout = self.layouts[self.group_index % self.layouts.len()].clone();
        maybe_pad(&mut rng, self.padding_chance, &layout, &mut out);
        out
    }
}

struct ClassicDecoder {
    tables: Arc<Vec<Table>>,
    table_index: usize,
    hints: Vec<u8>,
}

impl ClassicDecoder {
    /// 官方 `decodeBytes`：只挑提示位字符，凑满 4 个排序查表；表索引按**成功解出的字节**递增。
    fn decode_chunk(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
        if self.tables.is_empty() {
            return Err("sudoku table set missing".into());
        }
        for &b in input {
            let t = &self.tables[self.table_index % self.tables.len()];
            if !t.layout().is_hint(b) {
                continue;
            }
            self.hints.push(b);
            if self.hints.len() < 4 {
                continue;
            }
            let decoded = t
                .decode_hints([self.hints[0], self.hints[1], self.hints[2], self.hints[3]])
                .ok_or_else(|| "invalid sudoku hint tuple".to_string())?;
            out.push(decoded);
            self.hints.clear();
            self.table_index += 1;
        }
        Ok(())
    }
}

struct PackedDecoder {
    layouts: Vec<Layout>,
    group_index: usize,
    bit_buf: u64,
    bit_count: u32,
}

impl PackedDecoder {
    /// 官方 `decodePackedBytes`：`padMarker`（且不是提示位）清零 bit 缓冲。
    fn decode_chunk(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
        if self.layouts.is_empty() {
            return Err("sudoku layout set missing".into());
        }
        for &b in input {
            let layout = &self.layouts[self.group_index % self.layouts.len()];
            if !layout.is_hint(b) {
                if b == layout.pad_marker() {
                    self.bit_buf = 0;
                    self.bit_count = 0;
                }
                continue;
            }
            let group = layout
                .decode_group(b)
                .ok_or_else(|| format!("invalid packed sudoku byte: {}", b))?;
            self.group_index += 1;
            self.bit_buf = (self.bit_buf << 6) | group as u64;
            self.bit_count += 6;
            while self.bit_count >= 8 {
                self.bit_count -= 8;
                out.push(((self.bit_buf >> self.bit_count) & 0xff) as u8);
                if self.bit_count > 0 {
                    self.bit_buf &= (1u64 << self.bit_count) - 1;
                } else {
                    self.bit_buf = 0;
                }
            }
        }
        Ok(())
    }
}

fn pick_padding_chance(pmin: u8, pmax: u8) -> u8 {
    use rand::Rng as _;
    if pmax <= pmin {
        return pmin;
    }
    rand::thread_rng().gen_range(pmin..=pmax)
}

fn should_pad(rng: &mut impl rand::Rng, chance: u8) -> bool {
    if chance == 0 {
        return false;
    }
    if chance >= 100 {
        return true;
    }
    rng.gen_range(0..100u32) < chance as u32
}

fn random_padding(rng: &mut impl rand::Rng, layout: &Layout) -> u8 {
    let pool = layout.padding_pool();
    pool[rng.gen_range(0..pool.len())]
}

/// packed 的 padding 不能等于 `padMarker`（否则接收端会当成组边界重置）。
fn maybe_pad(rng: &mut impl rand::Rng, chance: u8, layout: &Layout, out: &mut Vec<u8>) {
    if !should_pad(rng, chance) {
        return;
    }
    if layout.padding_pool().len() == 1 {
        out.push(layout.padding_pool()[0]);
        return;
    }
    let marker = layout.pad_marker();
    loop {
        let b = random_padding(rng, layout);
        if b != marker {
            out.push(b);
            return;
        }
    }
}

enum Enc {
    Classic(ClassicEncoder),
    Packed(PackedEncoder),
}

enum Dec {
    Classic(ClassicDecoder),
    Packed(PackedDecoder),
}

/// `finalmask.tcp.sudoku` 的流包装：写侧编码整段、读侧解码整个流入字节。
pub struct SudokuStream<S> {
    inner: S,
    enc: Option<Enc>,
    dec: Option<Dec>,
    /// 编码后尚未写完的数据：(buffer, offset, 原始写入长度)。
    write_state: Option<(Vec<u8>, usize, usize)>,
    read_raw: Vec<u8>,
    read_pending: Vec<u8>,
}

impl<S> SudokuStream<S> {
    pub fn new(inner: S, cfg: &SudokuStreamCfg) -> Self {
        let layouts: Vec<Layout> = cfg.tables.iter().map(|t| t.layout().clone()).collect();
        let chance = pick_padding_chance(cfg.padding.0, cfg.padding.1);
        let (enc, dec) = if cfg.client {
            (
                Some(Enc::Classic(ClassicEncoder {
                    tables: cfg.tables.clone(),
                    padding_chance: chance,
                    table_index: 0,
                })),
                Some(Dec::Packed(PackedDecoder {
                    layouts,
                    group_index: 0,
                    bit_buf: 0,
                    bit_count: 0,
                })),
            )
        } else {
            (
                Some(Enc::Packed(PackedEncoder {
                    layouts,
                    padding_chance: chance,
                    group_index: 0,
                })),
                Some(Dec::Classic(ClassicDecoder {
                    tables: cfg.tables.clone(),
                    table_index: 0,
                    hints: Vec::with_capacity(4),
                })),
            )
        };
        Self {
            inner,
            enc,
            dec,
            write_state: None,
            read_raw: vec![0u8; 64 * 1024],
            read_pending: Vec::new(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SudokuStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        loop {
            if !me.read_pending.is_empty() {
                let n = me.read_pending.len().min(buf.remaining());
                buf.put_slice(&me.read_pending[..n]);
                me.read_pending.drain(..n);
                return Poll::Ready(Ok(()));
            }
            let mut raw = ReadBuf::new(&mut me.read_raw);
            match Pin::new(&mut me.inner).poll_read(cx, &mut raw) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = raw.filled().len();
                    if n == 0 {
                        return Poll::Ready(Ok(())); // EOF
                    }
                    let bytes = raw.filled().to_vec();
                    let mut out = Vec::new();
                    let res = match me.dec.as_mut() {
                        Some(Dec::Classic(d)) => d.decode_chunk(&bytes, &mut out),
                        Some(Dec::Packed(d)) => d.decode_chunk(&bytes, &mut out),
                        None => Ok(()),
                    };
                    if let Err(e) = res {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)));
                    }
                    me.read_pending = out;
                    if me.read_pending.is_empty() {
                        continue; // 这一段全是 padding，继续读
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SudokuStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if me.write_state.is_none() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let encoded = match me.enc.as_mut() {
                Some(Enc::Classic(e)) => e
                    .encode(buf)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
                Some(Enc::Packed(e)) => e.encode(buf),
                None => buf.to_vec(),
            };
            me.write_state = Some((encoded, 0, buf.len()));
        }
        let st = me.write_state.as_mut().expect("state set above");
        while st.1 < st.0.len() {
            let rest = &st.0[st.1..];
            match Pin::new(&mut me.inner).poll_write(cx, rest) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "sudoku stream write returned 0",
                    )))
                }
                Poll::Ready(Ok(n)) => st.1 += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let total = st.2;
        me.write_state = None;
        Poll::Ready(Ok(total))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sudoku::SudokuMask;

    fn tables(password: &str) -> Arc<Vec<Table>> {
        let mask = SudokuMask {
            password: password.to_string(),
            ..Default::default()
        };
        Arc::new(mask.build_tables().unwrap())
    }

    /// classic 编码 → classic 解码：跨多个 chunk 也要能还原（tableIndex 延续）。
    #[test]
    fn classic_roundtrip_across_chunks() {
        let tables = tables("sekret-sudoku");
        let mut enc = ClassicEncoder {
            tables: tables.clone(),
            padding_chance: 30,
            table_index: 0,
        };
        let mut dec = ClassicDecoder {
            tables,
            table_index: 0,
            hints: Vec::new(),
        };
        let input = b"hello sudoku stream, this is a fairly long payload".to_vec();
        let wire = enc.encode(&input).unwrap();
        let mut out = Vec::new();
        for chunk in wire.chunks(37) {
            dec.decode_chunk(chunk, &mut out).unwrap();
        }
        assert_eq!(out, input);
        // classic 会放大（每字节 4 个提示字符 + padding）。
        assert!(wire.len() > input.len() * 4);
    }

    /// packed 编码 → packed 解码：6 bit 分组 + 尾部 padMarker 重置。
    #[test]
    fn packed_roundtrip_across_chunks() {
        let tables = tables("sekret-sudoku");
        let layouts: Vec<Layout> = tables.iter().map(|t| t.layout().clone()).collect();
        let mut enc = PackedEncoder {
            layouts: layouts.clone(),
            padding_chance: 0,
            group_index: 0,
        };
        let mut dec = PackedDecoder {
            layouts,
            group_index: 0,
            bit_buf: 0,
            bit_count: 0,
        };
        // 故意用长度不是 3 的倍数（6bit/字节边界不对齐）。
        let input = b"abcdefghij1234567".to_vec();
        let wire = enc.encode(&input);
        let mut out = Vec::new();
        for chunk in wire.chunks(19) {
            dec.decode_chunk(chunk, &mut out).unwrap();
        }
        assert_eq!(out, input);
        // 无 padding 时长度可精确推算：每 6bit 一个字符，尾部不足 6bit 再补一组并加一个 padMarker。
        let groups = (input.len() * 8).div_ceil(6);
        assert_eq!(wire.len(), groups + 1);
    }

    /// 客户端写 classic、服务端读 classic；服务端写 packed、客户端读 packed。
    #[tokio::test]
    async fn asymmetric_directions_match_official() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let tables = tables("sekret-sudoku");
        let cli_cfg = SudokuStreamCfg {
            tables: tables.clone(),
            padding: (10, 20),
            client: true,
        };
        let srv_cfg = SudokuStreamCfg {
            tables,
            padding: (10, 20),
            client: false,
        };

        // 上行：客户端写（classic）→ 服务端读（classic）
        let (a, b) = tokio::io::duplex(64 * 1024);
        let mut cli_w = SudokuStream::new(a, &cli_cfg);
        let mut srv_r = SudokuStream::new(b, &srv_cfg);
        let up = b"ping-through-sudoku-tcp-uplink".to_vec();
        cli_w.write_all(&up).await.unwrap();
        cli_w.flush().await.unwrap();
        let mut got = vec![0u8; up.len()];
        srv_r.read_exact(&mut got).await.unwrap();
        assert_eq!(got, up);

        // 下行：服务端写（packed）→ 客户端读（packed）
        let (c, d) = tokio::io::duplex(64 * 1024);
        let mut srv_w = SudokuStream::new(c, &srv_cfg);
        let mut cli_r = SudokuStream::new(d, &cli_cfg);
        let down = b"pong-through-sudoku-tcp-downlink".to_vec();
        srv_w.write_all(&down).await.unwrap();
        srv_w.flush().await.unwrap();
        let mut got2 = vec![0u8; down.len()];
        cli_r.read_exact(&mut got2).await.unwrap();
        assert_eq!(got2, down);
    }

    #[test]
    fn pick_padding_chance_bounds() {
        // pmax <= pmin：短路返回 pmin（不做区间采样）。
        assert_eq!(pick_padding_chance(0, 0), 0);
        assert_eq!(pick_padding_chance(30, 10), 30);
        // 正常区间：多次采样都落在闭区间内。
        for _ in 0..300 {
            let c = pick_padding_chance(10, 20);
            assert!((10..=20).contains(&c));
        }
        for _ in 0..200 {
            let c = pick_padding_chance(0, 100);
            assert!((0..=100).contains(&c));
        }
    }

    #[test]
    fn should_pad_short_circuit() {
        let mut rng = rand::thread_rng();
        assert!(!should_pad(&mut rng, 0));
        assert!(should_pad(&mut rng, 100));
        assert!(should_pad(&mut rng, 255));
    }

    #[test]
    fn padding_helpers_invariants() {
        let tables = tables("sekret-sudoku");
        let layout = tables[0].layout();
        let pool = layout.padding_pool();
        assert!(!pool.is_empty());
        // 设计不变量：padding 字符与 marker 都不是提示位。
        for &b in pool {
            assert!(!layout.is_hint(b), "padding 字节 {b:#x} 不应是提示位");
        }
        assert!(!layout.is_hint(layout.pad_marker()));

        let mut rng = rand::thread_rng();
        // random_padding 始终取自 padding 池。
        for _ in 0..200 {
            let b = random_padding(&mut rng, layout);
            assert!(pool.contains(&b));
        }
        // chance=0：maybe_pad 不写入。
        let mut out = Vec::new();
        maybe_pad(&mut rng, 0, layout, &mut out);
        assert!(out.is_empty());
        // chance=100：恒写入一个池内字节；池长 >1 时循环避开 marker。
        for _ in 0..100 {
            let mut out = Vec::new();
            maybe_pad(&mut rng, 100, layout, &mut out);
            assert_eq!(out.len(), 1);
            assert!(pool.contains(&out[0]));
            if pool.len() > 1 {
                assert_ne!(out[0], layout.pad_marker());
            }
        }
    }

    #[test]
    fn classic_encoder_empty_input_and_missing_tables() {
        // 空输入在查表前早返回空串，即使表集为空也不报错。
        let mut enc = ClassicEncoder {
            tables: Arc::new(Vec::new()),
            padding_chance: 0,
            table_index: 0,
        };
        assert!(enc.encode(&[]).unwrap().is_empty());
        // 非空输入但缺表 → 明确错误。
        let err = enc.encode(b"x").unwrap_err();
        assert!(err.contains("sudoku table set missing"));
    }

    #[test]
    fn classic_decoder_missing_tables_and_skips_padding() {
        // 缺表直接报错。
        let mut dec = ClassicDecoder {
            tables: Arc::new(Vec::new()),
            table_index: 0,
            hints: Vec::new(),
        };
        let mut out = Vec::new();
        assert!(dec.decode_chunk(b"ab", &mut out).is_err());

        // 真实表：整段 padding（非提示位）被跳过，不产生输出、不残留 hints。
        let tables = tables("sekret-sudoku");
        let pool = tables[0].layout().padding_pool().to_vec();
        let mut dec = ClassicDecoder {
            tables: tables.clone(),
            table_index: 0,
            hints: Vec::new(),
        };
        let mut out = Vec::new();
        dec.decode_chunk(&pool, &mut out).unwrap();
        assert!(out.is_empty());
        assert!(dec.hints.is_empty());
    }

    #[test]
    fn packed_decoder_missing_layouts_and_marker_reset() {
        // 缺 layout 报错。
        let mut dec = PackedDecoder {
            layouts: Vec::new(),
            group_index: 0,
            bit_buf: 0,
            bit_count: 0,
        };
        let mut out = Vec::new();
        assert!(dec.decode_chunk(b"x", &mut out).is_err());

        // marker（非提示位）清零 bit 缓冲。
        let tables = tables("sekret-sudoku");
        let layout = tables[0].layout().clone();
        let marker = layout.pad_marker();
        assert!(!layout.is_hint(marker));
        let mut dec = PackedDecoder {
            layouts: vec![layout],
            group_index: 0,
            bit_buf: 0xffff,
            bit_count: 12,
        };
        let mut out = Vec::new();
        dec.decode_chunk(&[marker], &mut out).unwrap();
        assert!(out.is_empty());
        assert_eq!(dec.bit_buf, 0);
        assert_eq!(dec.bit_count, 0);
    }

    #[test]
    fn packed_encoder_empty_input_no_padding() {
        let tables = tables("sekret-sudoku");
        let layouts: Vec<Layout> = tables.iter().map(|t| t.layout().clone()).collect();
        let mut enc = PackedEncoder {
            layouts,
            padding_chance: 0,
            group_index: 0,
        };
        // 空输入：无 bit 组、chance=0 不补尾 padding，输出为空。
        assert!(enc.encode(&[]).is_empty());
    }

    #[tokio::test]
    async fn stream_new_wires_asymmetric_codecs() {
        let tables = tables("sekret-sudoku");
        let cfg_cli = SudokuStreamCfg {
            tables: tables.clone(),
            padding: (0, 0),
            client: true,
        };
        let cfg_srv = SudokuStreamCfg {
            tables,
            padding: (0, 0),
            client: false,
        };

        // 客户端：写 classic、读 packed。
        let (a, _b) = tokio::io::duplex(1024);
        let cli = SudokuStream::new(a, &cfg_cli);
        assert!(matches!(cli.enc, Some(Enc::Classic(_))));
        assert!(matches!(cli.dec, Some(Dec::Packed(_))));

        // 服务端：写 packed、读 classic。
        let (c, _d) = tokio::io::duplex(1024);
        let srv = SudokuStream::new(c, &cfg_srv);
        assert!(matches!(srv.enc, Some(Enc::Packed(_))));
        assert!(matches!(srv.dec, Some(Dec::Classic(_))));
    }
}
