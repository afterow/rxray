//! `finalmask.tcp.header-custom` / `finalmask.udp.header-custom` 的表达式求值器与序列执行。
//!
//! 照抄官方 `transport/internet/finalmask/header/custom/{evaluator.go,tcp.go,udp.go}`：
//! 伪装头部由一串「项」拼出来，每项是 `rand`（随机字节）/ `packet`（固定字节）/
//! `var`（复用前面 `capture` 抓到的值）/ `expr`（表达式树）之一，TCP 侧还多一个 `delay`。
//! TCP 握手是「客户端按 clients 逐条写、每写一条读一条 servers；服务端反过来读一条写一条」，
//! 读侧按 `measure` 出的长度消费字节并按 `packet`/`var`/`expr` 校验内容（`rand` 只校验长度）。

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 表达式求值结果：字节串或 64 位无符号整数。
#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Bytes(Vec<u8>),
    U64(u64),
}

impl Val {
    fn as_bytes(&self) -> Result<Vec<u8>, String> {
        match self {
            Val::Bytes(b) => Ok(b.clone()),
            _ => Err("expr value is not bytes".to_string()),
        }
    }

    fn as_u64(&self) -> Result<u64, String> {
        match self {
            Val::U64(v) => Ok(*v),
            _ => Err("expr value is not u64".to_string()),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Expr {
    pub op: String,
    pub args: Vec<ExprArg>,
}

#[derive(Clone, Debug)]
pub enum ExprArg {
    Bytes(Vec<u8>),
    U64(u64),
    Var(String),
    Metadata(String),
    Expr(Box<Expr>),
}

#[derive(Clone, Debug, Default)]
pub struct Item {
    pub delay_min: i64,
    pub delay_max: i64,
    pub rand: i32,
    pub rand_min: i32,
    pub rand_max: i32,
    pub packet: Vec<u8>,
    pub save: String,
    pub var: String,
    pub expr: Option<Expr>,
}

#[derive(Clone, Debug, Default)]
pub struct Sequence {
    pub items: Vec<Item>,
}

#[derive(Clone, Debug, Default)]
pub struct HdrCustomCfg {
    pub clients: Vec<Sequence>,
    pub servers: Vec<Sequence>,
    pub errors: Vec<Sequence>,
}

#[derive(Clone, Debug, Default)]
pub struct Ctx {
    pub vars: HashMap<String, Vec<u8>>,
    pub metadata: HashMap<String, Val>,
}

impl Ctx {
    pub fn new() -> Self {
        Self::default()
    }

    fn sizes(&self) -> HashMap<String, usize> {
        self.vars
            .iter()
            .map(|(k, v)| (k.clone(), v.len()))
            .collect()
    }

    fn metadata_u64(&mut self, name: &str, value: u64) {
        self.metadata.insert(name.to_string(), Val::U64(value));
    }
}

/// 按官方 `loadMetadata` 的口径填 `local_*` / `remote_*` 与 `src_*`/`dst_*` 别名。
pub fn load_metadata(
    ctx: &mut Ctx,
    local: Option<std::net::SocketAddr>,
    remote: Option<std::net::SocketAddr>,
) {
    if let Some(addr) = local {
        load_one(ctx, "local", addr);
        if let std::net::IpAddr::V4(ip) = addr.ip() {
            if let Some(v) = ipv4_u32(ip) {
                ctx.metadata_u64("dst_ip4_u32", v);
            }
        }
    }
    if let Some(addr) = remote {
        load_one(ctx, "remote", addr);
        if let std::net::IpAddr::V4(ip) = addr.ip() {
            if let Some(v) = ipv4_u32(ip) {
                ctx.metadata_u64("src_ip4_u32", v);
            }
        }
    }
}

fn load_one(ctx: &mut Ctx, prefix: &str, addr: std::net::SocketAddr) {
    let port = u64::from(addr.port());
    ctx.metadata_u64(&format!("{prefix}_port"), port);
    if prefix == "remote" {
        ctx.metadata_u64("src_port_u16", port);
    } else {
        ctx.metadata_u64("dst_port_u16", port);
    }
    if let std::net::IpAddr::V4(ip) = addr.ip() {
        if let Some(v) = ipv4_u32(ip) {
            ctx.metadata_u64(&format!("{prefix}_ip4_u32"), v);
        }
    }
}

fn ipv4_u32(ip: std::net::Ipv4Addr) -> Option<u64> {
    Some(u64::from(u32::from(ip)))
}

// ---- 逐项求值 ---------------------------------------------------------------

/// 官方 `evaluateItem`：按 rand / packet / var / expr 的顺序取第一个命中的种类。
pub fn evaluate_item(item: &Item, ctx: &mut Ctx) -> Result<Vec<u8>, String> {
    let value = if item.rand > 0 {
        random_bytes(item.rand as usize, item.rand_min, item.rand_max)?
    } else if !item.packet.is_empty() {
        item.packet.clone()
    } else if !item.var.is_empty() {
        match ctx.vars.get(&item.var) {
            Some(v) => v.clone(),
            None => return Err(format!("unknown variable: {}", item.var)),
        }
    } else if let Some(expr) = item.expr.as_ref() {
        evaluate_expr(expr, ctx)?.as_bytes()?
    } else {
        Vec::new()
    };
    if !item.save.is_empty() {
        ctx.vars.insert(item.save.clone(), value.clone());
    }
    Ok(value)
}

fn random_bytes(len: usize, min: i32, max: i32) -> Result<Vec<u8>, String> {
    let mut from = min as i64;
    let mut to = max as i64;
    if from > to {
        std::mem::swap(&mut from, &mut to);
    }
    let from = from.clamp(0, 255) as u8;
    let to = to.clamp(0, 255) as u8;
    let mut out = vec![0u8; len];
    if to.wrapping_sub(from) == 255 {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        for b in out.iter_mut() {
            *b = rng.gen();
        }
        return Ok(out);
    }
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let span = u32::from(to) - u32::from(from) + 1;
    for b in out.iter_mut() {
        *b = (u32::from(from) + rng.gen_range(0..span)) as u8;
    }
    Ok(out)
}

/// 官方 `evaluateExpr` 的全部 op。
pub fn evaluate_expr(expr: &Expr, ctx: &mut Ctx) -> Result<Val, String> {
    match expr.op.as_str() {
        "concat" => {
            let mut out = Vec::new();
            for arg in expr.args.iter() {
                let v = evaluate_arg(arg, ctx)?;
                out.extend_from_slice(&v.as_bytes()?);
            }
            Ok(Val::Bytes(out))
        }
        "slice" => {
            if expr.args.len() != 3 {
                return Err("slice expects 3 args".to_string());
            }
            let source = evaluate_arg(&expr.args[0], ctx)?.as_bytes()?;
            let offset = evaluate_arg(&expr.args[1], ctx)?.as_u64()?;
            let length = evaluate_arg(&expr.args[2], ctx)?.as_u64()?;
            let end = offset + length;
            if end > source.len() as u64 {
                return Err("slice out of bounds".to_string());
            }
            Ok(Val::Bytes(source[offset as usize..end as usize].to_vec()))
        }
        "xor16" => evaluate_xor(&expr.args, 0xFFFF, 2, ctx),
        "xor32" => evaluate_xor(&expr.args, 0xFFFF_FFFF, 4, ctx),
        "be16" => evaluate_pack(&expr.args, "be16", 2, true, ctx),
        "be32" => evaluate_pack(&expr.args, "be32", 4, true, ctx),
        "le16" => evaluate_pack(&expr.args, "le16", 2, false, ctx),
        "le32" => evaluate_pack(&expr.args, "le32", 4, false, ctx),
        "le64" => evaluate_pack(&expr.args, "le64", 8, false, ctx),
        "pad" => {
            if expr.args.len() != 3 {
                return Err("pad expects 3 args".to_string());
            }
            let source = evaluate_arg(&expr.args[0], ctx)?.as_bytes()?;
            let target = evaluate_arg(&expr.args[1], ctx)?.as_u64()?;
            let fill = evaluate_arg(&expr.args[2], ctx)?.as_bytes()?;
            if fill.is_empty() {
                return Err("pad fill must not be empty".to_string());
            }
            if target < source.len() as u64 {
                return Err("pad target shorter than source".to_string());
            }
            let mut out = source;
            while (out.len() as u64) < target {
                let remaining = target as usize - out.len();
                if remaining >= fill.len() {
                    out.extend_from_slice(&fill);
                } else {
                    out.extend_from_slice(&fill[..remaining]);
                }
            }
            Ok(Val::Bytes(out))
        }
        "truncate" => {
            if expr.args.len() != 2 {
                return Err("truncate expects 2 args".to_string());
            }
            let source = evaluate_arg(&expr.args[0], ctx)?.as_bytes()?;
            let length = evaluate_arg(&expr.args[1], ctx)?.as_u64()?;
            if length > source.len() as u64 {
                return Err("truncate out of bounds".to_string());
            }
            Ok(Val::Bytes(source[..length as usize].to_vec()))
        }
        "add" => eval_u64_binop(&expr.args, "add", ctx, |l, r| {
            l.checked_add(r).ok_or_else(|| "add overflow".to_string())
        }),
        "sub" => eval_u64_binop(&expr.args, "sub", ctx, |l, r| {
            l.checked_sub(r).ok_or_else(|| "sub underflow".to_string())
        }),
        "and" => eval_u64_binop(&expr.args, "and", ctx, |l, r| Ok(l & r)),
        "or" => eval_u64_binop(&expr.args, "or", ctx, |l, r| Ok(l | r)),
        "shl" => eval_u64_binop(&expr.args, "shl", ctx, |l, r| {
            if r >= 64 {
                return Err("shift out of range".to_string());
            }
            l.checked_shl(r as u32)
                .filter(|v| (v >> r) == l)
                .ok_or_else(|| "shl overflow".to_string())
        }),
        "shr" => eval_u64_binop(&expr.args, "shr", ctx, |l, r| {
            if r >= 64 {
                return Err("shift out of range".to_string());
            }
            Ok(l >> r)
        }),
        other => Err(format!("unsupported expr op: {other}")),
    }
}

pub fn evaluate_arg(arg: &ExprArg, ctx: &mut Ctx) -> Result<Val, String> {
    match arg {
        ExprArg::Bytes(b) => Ok(Val::Bytes(b.clone())),
        ExprArg::U64(v) => Ok(Val::U64(*v)),
        ExprArg::Var(name) => match ctx.vars.get(name) {
            Some(v) => Ok(Val::Bytes(v.clone())),
            None => Err(format!("unknown variable: {name}")),
        },
        ExprArg::Metadata(name) => match ctx.metadata.get(name) {
            Some(v) => Ok(v.clone()),
            None => Err(format!("unknown metadata: {name}")),
        },
        ExprArg::Expr(inner) => evaluate_expr(inner, ctx),
    }
}

fn eval_u64_binop(
    args: &[ExprArg],
    name: &str,
    ctx: &mut Ctx,
    op: impl Fn(u64, u64) -> Result<u64, String>,
) -> Result<Val, String> {
    if args.len() != 2 {
        return Err(format!("{name} expects 2 args"));
    }
    let left = evaluate_arg(&args[0], ctx)?.as_u64()?;
    let right = evaluate_arg(&args[1], ctx)?.as_u64()?;
    Ok(Val::U64(op(left, right)?))
}

fn evaluate_pack(
    args: &[ExprArg],
    name: &str,
    width: usize,
    big_endian: bool,
    ctx: &mut Ctx,
) -> Result<Val, String> {
    if args.len() != 1 {
        return Err(format!("{name} expects 1 arg"));
    }
    let v = evaluate_arg(&args[0], ctx)?.as_u64()?;
    let out = match width {
        2 => {
            if v > 0xFFFF {
                return Err(format!("{name} overflow"));
            }
            let mut o = vec![0u8; 2];
            if big_endian {
                o.copy_from_slice(&(v as u16).to_be_bytes());
            } else {
                o.copy_from_slice(&(v as u16).to_le_bytes());
            }
            o
        }
        4 => {
            if v > 0xFFFF_FFFF {
                return Err(format!("{name} overflow"));
            }
            let mut o = vec![0u8; 4];
            if big_endian {
                o.copy_from_slice(&(v as u32).to_be_bytes());
            } else {
                o.copy_from_slice(&(v as u32).to_le_bytes());
            }
            o
        }
        8 => v.to_le_bytes().to_vec(),
        _ => return Err("unsupported pack width".to_string()),
    };
    Ok(Val::Bytes(out))
}

fn evaluate_xor(args: &[ExprArg], mask: u64, width: usize, ctx: &mut Ctx) -> Result<Val, String> {
    if args.len() != 2 {
        return Err("xor expects 2 args".to_string());
    }
    let left = evaluate_arg(&args[0], ctx)?.as_u64()?;
    let right = evaluate_arg(&args[1], ctx)?.as_u64()?;
    if width == 2 && (left > 0xFFFF || right > 0xFFFF) {
        return Err("xor16 overflow".to_string());
    }
    if width == 4 && (left > 0xFFFF_FFFF || right > 0xFFFF_FFFF) {
        return Err("xor32 overflow".to_string());
    }
    Ok(Val::U64((left ^ right) & mask))
}

// ---- 长度测量 ---------------------------------------------------------------

/// 官方 `measureItem`：不产生字节，只算长度（读侧靠它决定消费多少）。
pub fn measure_item(item: &Item, sizes: &mut HashMap<String, usize>) -> Result<usize, String> {
    let size = if item.rand > 0 {
        item.rand as usize
    } else if !item.packet.is_empty() {
        item.packet.len()
    } else if !item.var.is_empty() {
        match sizes.get(&item.var) {
            Some(v) => *v,
            None => return Err(format!("unknown variable: {}", item.var)),
        }
    } else if let Some(expr) = item.expr.as_ref() {
        measure_expr(expr, sizes)?
    } else {
        0
    };
    if !item.save.is_empty() {
        sizes.insert(item.save.clone(), size);
    }
    Ok(size)
}

pub fn measure_expr(expr: &Expr, sizes: &mut HashMap<String, usize>) -> Result<usize, String> {
    match expr.op.as_str() {
        "concat" => {
            let mut total = 0usize;
            for arg in expr.args.iter() {
                total += measure_arg(arg, sizes)?;
            }
            Ok(total)
        }
        "slice" => {
            if expr.args.len() != 3 {
                return Err("slice expects 3 args".to_string());
            }
            match &expr.args[2] {
                ExprArg::U64(v) => Ok(*v as usize),
                _ => Err("slice length must be u64".to_string()),
            }
        }
        "be16" | "le16" => Ok(2),
        "be32" | "le32" => Ok(4),
        "le64" => Ok(8),
        "pad" => {
            if expr.args.len() != 3 {
                return Err("pad expects 3 args".to_string());
            }
            match &expr.args[1] {
                ExprArg::U64(v) => Ok(*v as usize),
                _ => Err("pad length must be u64".to_string()),
            }
        }
        "truncate" => {
            if expr.args.len() != 2 {
                return Err("truncate expects 2 args".to_string());
            }
            match &expr.args[1] {
                ExprArg::U64(v) => Ok(*v as usize),
                _ => Err("truncate length must be u64".to_string()),
            }
        }
        other => Err(format!("expr size is not bytes for op: {other}")),
    }
}

fn measure_arg(arg: &ExprArg, sizes: &mut HashMap<String, usize>) -> Result<usize, String> {
    match arg {
        ExprArg::Bytes(b) => Ok(b.len()),
        ExprArg::U64(_) => Err("u64 arg has no byte width".to_string()),
        ExprArg::Var(name) => match sizes.get(name) {
            Some(v) => Ok(*v),
            None => Err(format!("unknown variable: {name}")),
        },
        // 该报错仅出现在 `measure_arg` 的 capture 尺寸预热路径，与官方 `measureExprArg`
        // 同款（官方二进制同样含 `metadata not implemented:` 字面量）；运行期求值走
        // `evaluate_arg` 的 `ExprArg::Metadata` 分支，已支持 8 个 metadata 名：
        // local/remote_port、src/dst_port_u16、local/remote_ip4_u32、src/dst_ip4_u32
        // （TCP 官方↔官方双向握手已实测 echo 通过）；UDP 真链路尚未实测。
        ExprArg::Metadata(name) => Err(format!("metadata not implemented: {name}")),
        ExprArg::Expr(inner) => measure_expr(inner, sizes),
    }
}

/// 只用来预热 `capture` 尺寸表（官方 `collectSavedUDPSizes`，UDP 侧批次才会用到）。
#[allow(dead_code)]
pub fn collect_saved_sizes(items: &[Item]) -> HashMap<String, usize> {
    let mut sizes = HashMap::new();
    for item in items {
        if let Ok(size) = measure_item(item, &mut sizes) {
            if !item.save.is_empty() {
                sizes.insert(item.save.clone(), size);
            }
        }
    }
    sizes
}

// ---- 连接状态缓存（官方 5s TTL，按 local|remote 复用 capture） -----------------

struct StateStore {
    entries: Mutex<HashMap<String, (Ctx, Instant)>>,
}

fn state_store() -> &'static StateStore {
    static STORE: OnceLock<StateStore> = OnceLock::new();
    STORE.get_or_init(|| StateStore {
        entries: Mutex::new(HashMap::new()),
    })
}

const STATE_TTL: Duration = Duration::from_secs(5);

pub fn state_key(
    local: Option<std::net::SocketAddr>,
    remote: Option<std::net::SocketAddr>,
) -> String {
    let l = local.map(|a| a.to_string()).unwrap_or_default();
    let r = remote.map(|a| a.to_string()).unwrap_or_default();
    format!("{l}|{r}")
}

pub fn state_get(key: &str) -> Option<HashMap<String, Vec<u8>>> {
    let mut map = state_store().entries.lock().ok()?;
    match map.get(key) {
        Some((ctx, expires)) => {
            if Instant::now() > *expires {
                map.remove(key);
                None
            } else {
                Some(ctx.vars.clone())
            }
        }
        None => None,
    }
}

pub fn state_set(key: &str, vars: HashMap<String, Vec<u8>>) {
    if let Ok(mut map) = state_store().entries.lock() {
        map.insert(
            key.to_string(),
            (
                Ctx {
                    vars,
                    metadata: HashMap::new(),
                },
                Instant::now() + STATE_TTL,
            ),
        );
    }
}

/// 官方 `evaluateUDPItemsWithContext`：按序求值并拼成整个 UDP 头。
pub fn evaluate_items(items: &[Item], ctx: &mut Ctx) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for item in items.iter() {
        out.extend_from_slice(&evaluate_item(item, ctx)?);
    }
    Ok(out)
}

/// 官方 `measureUDPItemsWithFallback`：`fallback` 是发送侧 `capture` 的尺寸表，
/// 接收序列里 `reuse` 这些变量时靠它算长度。
pub fn measure_items(
    items: &[Item],
    fallback: Option<&HashMap<String, usize>>,
) -> Result<usize, String> {
    let mut sizes: HashMap<String, usize> = fallback.cloned().unwrap_or_default();
    let mut total = 0usize;
    for item in items.iter() {
        total += measure_item(item, &mut sizes)?;
    }
    Ok(total)
}

/// 官方 `matchUDPItems`：从 `data` 开头按序校验整段头，返回本次捕获的变量表。
pub fn match_items(
    items: &[Item],
    data: &[u8],
    total_size: usize,
    initial: Option<&HashMap<String, Vec<u8>>>,
) -> Option<HashMap<String, Vec<u8>>> {
    if data.len() < total_size {
        return None;
    }
    let mut ctx = Ctx::new();
    if let Some(v) = initial {
        ctx.vars = v.clone();
    }
    let mut offset = 0usize;
    for item in items.iter() {
        let mut sizes = ctx.sizes();
        let length = measure_item(item, &mut sizes).ok()?;
        if data.len() < offset + length {
            return None;
        }
        let segment = data[offset..offset + length].to_vec();
        if item.rand > 0 {
            // 随机填充只校验长度。
        } else if !item.packet.is_empty() {
            if segment != item.packet {
                return None;
            }
        } else if !item.var.is_empty() {
            match ctx.vars.get(&item.var) {
                Some(v) if *v == segment => {}
                _ => return None,
            }
        } else if let Some(expr) = item.expr.as_ref() {
            match evaluate_expr(expr, &mut ctx) {
                Ok(v) => match v.as_bytes() {
                    Ok(b) if b == segment => {}
                    _ => return None,
                },
                Err(_) => return None,
            }
        }
        if !item.save.is_empty() {
            ctx.vars.insert(item.save.clone(), segment);
        }
        offset += length;
    }
    Some(ctx.vars)
}

// ---- 序列执行 ---------------------------------------------------------------

fn rand_between(from: i64, to: i64) -> i64 {
    let (mut a, mut b) = (from, to);
    if a > b {
        std::mem::swap(&mut a, &mut b);
    }
    let d = b - a;
    if d == 0 || d == 1 {
        return a;
    }
    use rand::Rng;
    a + rand::thread_rng().gen_range(0..d)
}

/// 写一条序列：`delay` 项先把已攒的字节冲刷出去再 sleep，其余项合并成一次写。
pub async fn write_sequence<W: AsyncWrite + Unpin>(
    w: &mut W,
    seq: &Sequence,
    ctx: &mut Ctx,
) -> Result<(), String> {
    let mut merged: Vec<u8> = Vec::new();
    for item in seq.items.iter() {
        if item.delay_max > 0 {
            if !merged.is_empty() {
                w.write_all(&merged)
                    .await
                    .map_err(|e| format!("write header: {e}"))?;
                merged.clear();
            }
            let ms = rand_between(item.delay_min, item.delay_max);
            if ms > 0 {
                tokio::time::sleep(Duration::from_millis(ms as u64)).await;
            }
        }
        merged.extend_from_slice(&evaluate_item(item, ctx)?);
    }
    if !merged.is_empty() {
        w.write_all(&merged)
            .await
            .map_err(|e| format!("write header: {e}"))?;
    }
    Ok(())
}

/// 读一条序列：长度来自 `measure`，内容按种类校验（`rand` 只校验长度）。
pub async fn read_sequence<R: AsyncRead + Unpin>(
    r: &mut R,
    seq: &Sequence,
    ctx: &mut Ctx,
) -> Result<(), String> {
    for item in seq.items.iter() {
        let mut sizes = ctx.sizes();
        let length = measure_item(item, &mut sizes)?;
        let mut buf = vec![0u8; length];
        if length > 0 {
            r.read_exact(&mut buf)
                .await
                .map_err(|e| format!("read header: {e}"))?;
        }
        if item.rand > 0 {
            // 随机填充只校验长度。
        } else if !item.packet.is_empty() {
            if buf != item.packet {
                return Err("header auth failed".to_string());
            }
        } else if !item.var.is_empty() {
            match ctx.vars.get(&item.var) {
                Some(v) if *v == buf => {}
                _ => return Err("header auth failed".to_string()),
            }
        } else if let Some(expr) = item.expr.as_ref() {
            let expected = evaluate_expr(expr, ctx)?.as_bytes()?;
            if expected != buf {
                return Err("header auth failed".to_string());
            }
        }
        if !item.save.is_empty() {
            ctx.vars.insert(item.save.clone(), buf);
        }
    }
    Ok(())
}

/// 客户端侧：按 `clients` 逐条写、每写一条读一条 `servers`，最后读完剩余 `servers`。
pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    cfg: &HdrCustomCfg,
    ctx: &mut Ctx,
) -> Result<(), String> {
    let mut j = 0usize;
    for i in 0..cfg.clients.len() {
        write_sequence(io, &cfg.clients[i], ctx).await?;
        if j < cfg.servers.len() {
            read_sequence(io, &cfg.servers[j], ctx).await?;
            j += 1;
        }
    }
    while j < cfg.servers.len() {
        read_sequence(io, &cfg.servers[j], ctx).await?;
        j += 1;
    }
    Ok(())
}

/// 服务端侧：按 `clients` 逐条读、每读一条写一条 `servers`；读失败时回 `errors[i]`。
pub async fn server_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    cfg: &HdrCustomCfg,
    ctx: &mut Ctx,
) -> Result<(), String> {
    let mut j = 0usize;
    for i in 0..cfg.clients.len() {
        if let Err(e) = read_sequence(io, &cfg.clients[i], ctx).await {
            if i < cfg.errors.len() {
                let _ = write_sequence(io, &cfg.errors[i], ctx).await;
            }
            return Err(e);
        }
        if j < cfg.servers.len() {
            write_sequence(io, &cfg.servers[j], ctx).await?;
            j += 1;
        }
    }
    while j < cfg.servers.len() {
        write_sequence(io, &cfg.servers[j], ctx).await?;
        j += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes_expr(items: Vec<ExprArg>) -> Expr {
        Expr {
            op: "concat".to_string(),
            args: items,
        }
    }

    #[test]
    fn eval_core_ops_match_golden() {
        let mut ctx = Ctx::new();
        // pad(concat(0x41), 5, "ab") -> "A" + "abab" + "a"
        let pad = Expr {
            op: "pad".to_string(),
            args: vec![
                ExprArg::Bytes(b"A".to_vec()),
                ExprArg::U64(5),
                ExprArg::Bytes(b"ab".to_vec()),
            ],
        };
        assert_eq!(
            evaluate_expr(&pad, &mut ctx).unwrap(),
            Val::Bytes(b"Aabab".to_vec())
        );
        // slice(pad,1,2) -> "ab"
        let slice = Expr {
            op: "slice".to_string(),
            args: vec![
                ExprArg::Expr(Box::new(pad)),
                ExprArg::U64(1),
                ExprArg::U64(2),
            ],
        };
        assert_eq!(
            evaluate_expr(&slice, &mut ctx).unwrap(),
            Val::Bytes(b"ab".to_vec())
        );
        // be16(0x1234) / le16(0x1234)
        let be = Expr {
            op: "be16".to_string(),
            args: vec![ExprArg::U64(0x1234)],
        };
        assert_eq!(
            evaluate_expr(&be, &mut ctx).unwrap(),
            Val::Bytes(vec![0x12, 0x34])
        );
        let le = Expr {
            op: "le64".to_string(),
            args: vec![ExprArg::U64(1)],
        };
        assert_eq!(
            evaluate_expr(&le, &mut ctx).unwrap(),
            Val::Bytes(vec![1, 0, 0, 0, 0, 0, 0, 0])
        );
        // add/sub/shl/shr/xor
        let add = Expr {
            op: "add".to_string(),
            args: vec![ExprArg::U64(2), ExprArg::U64(3)],
        };
        assert_eq!(evaluate_expr(&add, &mut ctx).unwrap(), Val::U64(5));
        let sub = Expr {
            op: "sub".to_string(),
            args: vec![ExprArg::U64(2), ExprArg::U64(3)],
        };
        assert!(evaluate_expr(&sub, &mut ctx)
            .unwrap_err()
            .contains("sub underflow"));
        let shl = Expr {
            op: "shl".to_string(),
            args: vec![ExprArg::U64(1), ExprArg::U64(64)],
        };
        assert!(evaluate_expr(&shl, &mut ctx)
            .unwrap_err()
            .contains("shift out of range"));
        let xor = Expr {
            op: "xor16".to_string(),
            args: vec![ExprArg::U64(0x1234), ExprArg::U64(0xFFFF)],
        };
        assert_eq!(evaluate_expr(&xor, &mut ctx).unwrap(), Val::U64(0xEDCB));
        // truncate + 越界
        let tr = Expr {
            op: "truncate".to_string(),
            args: vec![ExprArg::Bytes(b"abcd".to_vec()), ExprArg::U64(2)],
        };
        assert_eq!(
            evaluate_expr(&tr, &mut ctx).unwrap(),
            Val::Bytes(b"ab".to_vec())
        );
        let bad = Expr {
            op: "truncate".to_string(),
            args: vec![ExprArg::Bytes(b"ab".to_vec()), ExprArg::U64(3)],
        };
        assert!(evaluate_expr(&bad, &mut ctx)
            .unwrap_err()
            .contains("truncate out of bounds"));
        // 未知 op / 未知变量
        let nope = Expr {
            op: "nope".to_string(),
            args: vec![ExprArg::U64(1)],
        };
        assert!(evaluate_expr(&nope, &mut ctx)
            .unwrap_err()
            .contains("unsupported expr op: nope"));
        let var = Expr {
            op: "concat".to_string(),
            args: vec![ExprArg::Var("missing".to_string())],
        };
        assert!(evaluate_expr(&var, &mut ctx)
            .unwrap_err()
            .contains("unknown variable: missing"));
    }

    #[test]
    fn udp_items_roundtrip_and_match() {
        // 发送序列：4B 固定随机（capture txid）+ "HC" + be16(0x1234)
        let items = vec![
            Item {
                rand: 4,
                rand_min: 0x41,
                rand_max: 0x41,
                save: "txid".into(),
                ..Default::default()
            },
            Item {
                packet: b"HC".to_vec(),
                ..Default::default()
            },
            Item {
                expr: Some(Expr {
                    op: "be16".to_string(),
                    args: vec![ExprArg::U64(0x1234)],
                }),
                ..Default::default()
            },
        ];
        let mut ctx = Ctx::new();
        ctx.vars.insert("txid".to_string(), vec![0x41; 4]);
        let header = evaluate_items(&items, &mut ctx).unwrap();
        assert_eq!(header.len(), 8);
        assert_eq!(&header[4..6], b"HC");
        assert_eq!(&header[6..8], &[0x12, 0x34]);
        assert_eq!(measure_items(&items, None).unwrap(), 8);

        // 接收序列：先 packet 校验首段，再 capture 一段、用 reuse 复核同一段。
        // 注意 `reuse` 依赖尺寸表：首次匹配时 `vars` 为空，只有同序列里已 capture 的
        // 变量才有尺寸（官方的 `matchUDPItems` 同样只认 `ctx.vars`）。
        let recv = vec![
            Item {
                packet: b"HC".to_vec(),
                ..Default::default()
            },
            Item {
                rand: 4,
                save: "tag".into(),
                ..Default::default()
            },
            Item {
                var: "tag".into(),
                ..Default::default()
            },
        ];
        let data = [b"HC".as_slice(), &[0x41u8; 8]].concat();
        let vars = match_items(&recv, &data, 10, None).unwrap();
        assert_eq!(vars.get("tag").unwrap(), &vec![0x41u8; 4]);
        // 内容不匹配 / 长度不够 都返回 None
        let mut bad = data.clone();
        bad[0] = b'X';
        assert!(match_items(&recv, &bad, 10, None).is_none());
        assert!(match_items(&recv, &data[..8], 10, None).is_none());
    }

    #[test]
    fn measure_matches_eval_widths() {
        let mut sizes = HashMap::new();
        let mut ctx = Ctx::new();
        // concat(bytes(3), be16(x), slice("abcd",1,2), pad("a",4,"b")) = 3+2+2+4
        let e = bytes_expr(vec![
            ExprArg::Bytes(vec![1, 2, 3]),
            ExprArg::Expr(Box::new(Expr {
                op: "be16".to_string(),
                args: vec![ExprArg::U64(0x0100)],
            })),
            ExprArg::Expr(Box::new(Expr {
                op: "slice".to_string(),
                args: vec![
                    ExprArg::Bytes(b"abcd".to_vec()),
                    ExprArg::U64(1),
                    ExprArg::U64(2),
                ],
            })),
            ExprArg::Expr(Box::new(Expr {
                op: "pad".to_string(),
                args: vec![
                    ExprArg::Bytes(b"a".to_vec()),
                    ExprArg::U64(4),
                    ExprArg::Bytes(b"b".to_vec()),
                ],
            })),
        ]);
        assert_eq!(measure_expr(&e, &mut sizes).unwrap(), 11);
        let produced = evaluate_expr(&e, &mut ctx).unwrap().as_bytes().unwrap();
        assert_eq!(produced.len(), 11);
    }

    #[test]
    fn tcp_handshake_roundtrip_reuses_capture() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let cfg = HdrCustomCfg {
                clients: vec![Sequence {
                    items: vec![Item {
                        rand: 2,
                        rand_min: 0x2a,
                        rand_max: 0x2a,
                        save: "txid".into(),
                        ..Default::default()
                    }],
                }],
                servers: vec![Sequence {
                    items: vec![Item {
                        var: "txid".into(),
                        ..Default::default()
                    }],
                }],
                errors: vec![],
            };
            let (mut a, mut b) = tokio::io::duplex(4096);
            let cfg2 = cfg.clone();
            let srv = tokio::spawn(async move {
                let mut ctx = Ctx::new();
                server_handshake(&mut b, &cfg2, &mut ctx).await?;
                b.write_all(b"pong").await.map_err(|e| e.to_string())
            });
            let mut ctx = Ctx::new();
            client_handshake(&mut a, &cfg, &mut ctx).await.unwrap();
            assert_eq!(ctx.vars.get("txid").unwrap(), &vec![0x2a, 0x2a]);
            let mut got = [0u8; 4];
            a.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"pong");
            srv.await.unwrap().unwrap();
        });
    }

    #[test]
    fn tcp_handshake_rejects_mismatched_server_sequence() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let cli_cfg = HdrCustomCfg {
                clients: vec![Sequence {
                    items: vec![Item {
                        rand: 2,
                        rand_min: 0x2a,
                        rand_max: 0x2a,
                        save: "txid".into(),
                        ..Default::default()
                    }],
                }],
                servers: vec![Sequence {
                    items: vec![Item {
                        var: "txid".into(),
                        ..Default::default()
                    }],
                }],
                errors: vec![],
            };
            let srv_cfg = HdrCustomCfg {
                clients: vec![Sequence {
                    items: vec![Item {
                        rand: 2,
                        save: "txid".into(),
                        ..Default::default()
                    }],
                }],
                servers: vec![Sequence {
                    items: vec![Item {
                        packet: vec![1, 2],
                        ..Default::default()
                    }],
                }],
                errors: vec![],
            };
            let (mut a, mut b) = tokio::io::duplex(4096);
            let srv = tokio::spawn(async move {
                let mut ctx = Ctx::new();
                server_handshake(&mut b, &srv_cfg, &mut ctx).await.is_err()
            });
            let mut ctx = Ctx::new();
            let res = client_handshake(&mut a, &cli_cfg, &mut ctx).await;
            assert!(res.is_err(), "{res:?}");
            // 服务端只负责读 clients 并回 servers，不校验回包内容，所以它这一侧是成功的
            // （官方同款测试里服务端随后 Read 会超时）。
            assert!(!srv.await.unwrap());
        });
    }

    fn expr_be16_metadata(name: &str) -> Expr {
        Expr {
            op: "be16".to_string(),
            args: vec![ExprArg::Metadata(name.to_string())],
        }
    }

    #[test]
    fn tcp_handshake_sees_local_and_remote_metadata() {
        // 官方 `tcpCustomClientConn.Wrap` / `tcpCustomServerConn.Handshake` 都用
        // `newEvalContextWithAddrs(LocalAddr(), RemoteAddr())` 建 ctx，所以
        // `be16(remote_port)` 在客户端写、`be16(local_port)` 在服务端读必须得到同一串字节。
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let cfg = HdrCustomCfg {
                clients: vec![Sequence {
                    items: vec![Item {
                        expr: Some(expr_be16_metadata("remote_port")),
                        ..Default::default()
                    }],
                }],
                servers: vec![Sequence {
                    items: vec![Item {
                        packet: b"pong".to_vec(),
                        ..Default::default()
                    }],
                }],
                errors: vec![],
            };
            let (mut a, mut b) = tokio::io::duplex(4096);
            let cfg2 = cfg.clone();
            let srv_cfg = HdrCustomCfg {
                clients: vec![Sequence {
                    items: vec![Item {
                        expr: Some(expr_be16_metadata("local_port")),
                        ..Default::default()
                    }],
                }],
                servers: cfg.servers.clone(),
                errors: vec![],
            };
            let srv = tokio::spawn(async move {
                let mut ctx = Ctx::new();
                load_metadata(
                    &mut ctx,
                    "127.0.0.1:12345".parse().ok(),
                    "127.0.0.1:50413".parse().ok(),
                );
                server_handshake(&mut b, &srv_cfg, &mut ctx).await
            });
            let mut ctx = Ctx::new();
            load_metadata(
                &mut ctx,
                "127.0.0.1:50413".parse().ok(),
                "127.0.0.1:12345".parse().ok(),
            );
            // `servers` 序列在握手阶段就被读掉（官方 `client_handshake` 同款），
            // 所以这里只要两侧都成功即说明 2 字节头部按 metadata 对齐了。
            client_handshake(&mut a, &cfg2, &mut ctx).await.unwrap();
            srv.await.unwrap().unwrap();
        });
    }

    #[test]
    fn metadata_aliases_match_official_direction() {
        // local → dst_*、remote → src_*（官方 `loadIPPortMetadata` 的别名方向）。
        let mut ctx = Ctx::new();
        load_metadata(
            &mut ctx,
            "10.0.0.1:1111".parse().ok(),
            "10.0.0.2:2222".parse().ok(),
        );
        assert_eq!(ctx.metadata.get("dst_port_u16"), Some(&Val::U64(1111)));
        assert_eq!(ctx.metadata.get("src_port_u16"), Some(&Val::U64(2222)));
        assert_eq!(
            ctx.metadata
                .get("local_ip4_u32")
                .and_then(|v| v.as_u64().ok()),
            Some(0x0a00_0001)
        );
        assert_eq!(
            ctx.metadata
                .get("dst_ip4_u32")
                .and_then(|v| v.as_u64().ok()),
            Some(0x0a00_0001)
        );
        assert_eq!(
            ctx.metadata
                .get("remote_ip4_u32")
                .and_then(|v| v.as_u64().ok()),
            Some(0x0a00_0002)
        );
        assert_eq!(
            ctx.metadata
                .get("src_ip4_u32")
                .and_then(|v| v.as_u64().ok()),
            Some(0x0a00_0002)
        );
    }

    #[test]
    fn measure_rejects_metadata_like_official() {
        // 官方 `measureExprArg` 对 metadata 直接报错（metadata 是运行期量）。
        // 静态定长 op（`be16` 等）官方不查参数，只有 `concat` 这类才会落到
        // `measureExprArg`，metadata 在那里报错。
        let expr = Expr {
            op: "concat".to_string(),
            args: vec![ExprArg::Metadata("remote_port".to_string())],
        };
        let mut sizes = HashMap::new();
        let err = measure_expr(&expr, &mut sizes).unwrap_err();
        assert_eq!(err, "metadata not implemented: remote_port");
    }

    #[test]
    fn rand_between_bounds_and_degenerate() {
        // 退化区间：d=0 / d=1 直接返回下界
        assert_eq!(rand_between(7, 7), 7);
        assert_eq!(rand_between(10, 11), 10);
        assert_eq!(rand_between(11, 10), 10); // 反向输入交换后 d=1
        assert_eq!(rand_between(0, 1), 0);
        // 正常半开区间 [a, b)：多次采样都落在 [10, 19]
        for _ in 0..2000 {
            let v = rand_between(10, 20);
            assert!((10..20).contains(&v), "v={v} 越界");
        }
        // 反向输入自动交换，结果落在 [0, 99]
        for _ in 0..500 {
            let v = rand_between(100, 0);
            assert!((0..100).contains(&v), "v={v} 越界");
        }
    }

    #[test]
    fn state_key_formats_local_remote() {
        let l: std::net::SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let r: std::net::SocketAddr = "10.0.0.1:443".parse().unwrap();
        assert_eq!(state_key(Some(l), Some(r)), "127.0.0.1:5000|10.0.0.1:443");
        assert_eq!(state_key(None, None), "|");
        assert_eq!(state_key(Some(l), None), "127.0.0.1:5000|");
        assert_eq!(state_key(None, Some(r)), "|10.0.0.1:443");
    }

    #[test]
    fn state_set_get_roundtrip_and_isolation() {
        let key = format!(
            "test-hdr-custom-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        // 初始缺失
        assert!(state_get(&key).is_none());

        let mut vars = HashMap::new();
        vars.insert("cap".to_string(), vec![1u8, 2, 3]);
        state_set(&key, vars);
        let got = state_get(&key).expect("刚写入应可读到");
        assert_eq!(got.get("cap").map(|v| v.as_slice()), Some(&[1u8, 2, 3][..]));

        // 不同 key 隔离
        let other = format!("{key}-other");
        assert!(state_get(&other).is_none());

        // 覆盖写
        let mut vars2 = HashMap::new();
        vars2.insert("cap".to_string(), vec![9u8]);
        state_set(&key, vars2);
        let got2 = state_get(&key).unwrap();
        assert_eq!(got2.get("cap").map(|v| v.as_slice()), Some(&[9u8][..]));
    }
}

#[cfg(test)]
mod hdr_custom_saved_sizes_gap_tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn collect_saved_sizes_measures_packet_rand_and_var_chain() {
        let items = vec![
            Item {
                packet: vec![1u8, 2, 3, 4],
                save: "cap1".to_string(),
                ..Default::default()
            },
            Item {
                rand: 10,
                save: "cap2".to_string(),
                ..Default::default()
            },
            Item {
                var: "cap1".to_string(),
                save: "cap3".to_string(),
                ..Default::default()
            },
        ];
        let sizes = collect_saved_sizes(&items);
        assert_eq!(sizes.get("cap1"), Some(&4));
        assert_eq!(sizes.get("cap2"), Some(&10));
        assert_eq!(sizes.get("cap3"), Some(&4));
        assert_eq!(sizes.len(), 3);
    }

    #[test]
    fn collect_saved_sizes_skips_failed_measure_and_empty_save() {
        let items = vec![
            // 引用不存在的变量 → measure 失败，即使有 save 也不入库。
            Item {
                var: "missing".to_string(),
                save: "bad".to_string(),
                ..Default::default()
            },
            // 测量成功但 save 为空 → 不写入尺寸表。
            Item {
                packet: vec![0u8; 3],
                save: String::new(),
                ..Default::default()
            },
            Item {
                packet: vec![1u8, 2],
                save: "ok".to_string(),
                ..Default::default()
            },
        ];
        let sizes = collect_saved_sizes(&items);
        assert_eq!(sizes.len(), 1);
        assert_eq!(sizes.get("ok"), Some(&2));
        assert!(!sizes.contains_key("bad"));
    }

    #[test]
    fn collect_saved_sizes_empty_input() {
        assert!(collect_saved_sizes(&[]).is_empty());
    }

    #[test]
    fn ipv4_u32_matches_network_byte_order() {
        assert_eq!(ipv4_u32(Ipv4Addr::new(0, 0, 0, 0)), Some(0));
        assert_eq!(ipv4_u32(Ipv4Addr::new(1, 2, 3, 4)), Some(0x0102_0304));
        assert_eq!(
            ipv4_u32(Ipv4Addr::new(255, 255, 255, 255)),
            Some(u64::from(u32::MAX))
        );
    }
}
