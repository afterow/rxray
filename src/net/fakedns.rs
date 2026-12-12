//! 官方 `app/dns/fakedns`：把域名映射到保留网段里的假 IP。
//!
//! 三件套一起用才有意义：顶层 `fakeDns` 建池、`dns.servers` 里写 `"fakedns"`
//! 让 A/AAAA 查询回假地址、`sniffing.destOverride` 写 `"fakedns"` 在出站前
//! 把假地址还原成域名（真域名只在本进程的表里，DNS 报文里从不出现）。
//!
//! 地址算法照官方 `Holder.GetFakeIPForDomain`：候选 = 池首地址 + `unixMilli`
//! 对「池大小」取模，被别的域名占着就 +1、越界回绕。所以同一个域名重启后
//! 通常换地址，这也是官方行为（表在内存里）。

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// 一个假地址池：`fakeDns.ipPool` + `fakeDns.poolSize`。
pub(crate) struct FakeDnsPool {
    /// 池首地址的数值形式（IPv4 用 32 位、IPv6 用 128 位）。
    base: u128,
    /// 地址位宽：32 或 128。
    bits: u32,
    /// 池内可用地址位数 = bits - 前缀长度。
    rooms: u32,
    /// 是否 IPv6 池（决定它答 A 还是 AAAA）。
    v6: bool,
    /// `poolSize`：LRU 容量。
    cap: usize,
    state: Mutex<PoolState>,
}

#[derive(Default)]
struct PoolState {
    /// 最近使用顺序，队头最旧（命中会移到队尾，等价官方 LRU）。
    order: VecDeque<String>,
    by_domain: HashMap<String, u128>,
    /// 反向表：假地址 → 域名（键用大端字节，IPv4 / IPv6 不混淆）。
    by_ip: HashMap<Vec<u8>, String>,
}

impl FakeDnsPool {
    /// 官方 `Holder.initialize`：解析 CIDR、校验 LRU 容量与池容量。
    pub(crate) fn new(cidr: &str, lru_size: usize) -> Result<Self, String> {
        let (base, bits) = parse_cidr(cidr)
            .ok_or_else(|| format!("Unable to parse CIDR for Fake DNS IP assignment: {cidr}"))?;
        let rooms = bits - prefix_len_of(cidr, bits);
        // 官方 `math.Log2(lruSize) >= rooms` 就报错；容量必须严格小于池容量。
        if (lru_size.max(1) as f64).log2() >= f64::from(rooms) {
            return Err("LRU size is bigger than subnet size".to_string());
        }
        Ok(Self {
            base,
            bits,
            rooms,
            v6: bits == 128,
            cap: lru_size,
            state: Mutex::new(PoolState::default()),
        })
    }

    pub(crate) fn is_v6(&self) -> bool {
        self.v6
    }

    /// 官方 `IsIPInIPPool`：只判网段，不查表。
    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        match (self.v6, ip) {
            (false, IpAddr::V4(v4)) => {
                let v = u128::from(u32::from(v4));
                let mask = if self.rooms >= 32 {
                    0
                } else {
                    u32::MAX << self.rooms
                };
                ((v as u32) & mask) == ((self.base as u32) & mask)
            }
            (true, IpAddr::V6(v6)) => {
                let v = u128::from(v6);
                let mask = if self.rooms >= 128 {
                    0
                } else {
                    u128::MAX << self.rooms
                };
                (v & mask) == (self.base & mask)
            }
            _ => false,
        }
    }

    /// 官方 `GetFakeIPForDomain3`：池族与请求族不匹配时回空。
    pub(crate) fn get_fake_ip_for_domain3(
        &self,
        domain: &str,
        ipv4: bool,
        ipv6: bool,
    ) -> Vec<IpAddr> {
        if (self.v6 && ipv6) || (!self.v6 && ipv4) {
            self.get_fake_ip(domain)
        } else {
            Vec::new()
        }
    }

    pub(crate) fn get_fake_ip(&self, domain: &str) -> Vec<IpAddr> {
        let key = domain.trim_end_matches('.').to_ascii_lowercase();
        let mut st = match self.state.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        if let Some(v) = st.by_domain.get(&key).copied() {
            touch(&mut st, &key);
            return vec![self.to_ip(v)];
        }
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        // 官方只对 `rooms < 64` 取模；rooms >= 64 时直接用毫秒数。
        let mut v = if self.rooms < 64 {
            self.base + (now_ms % (1u128 << self.rooms))
        } else {
            self.base + now_ms
        };
        // 撞上别的域名就往后挪一格，挪出池尾回到池首。
        let end = if self.rooms >= 128 {
            None
        } else {
            self.base.checked_add(1u128 << self.rooms)
        };
        while st.by_ip.contains_key(&ip_key(self.to_ip(v))) {
            v += 1;
            if let Some(end) = end {
                if v >= end {
                    v = self.base;
                }
            }
        }
        st.by_domain.insert(key.clone(), v);
        st.by_ip.insert(ip_key(self.to_ip(v)), key.clone());
        st.order.push_back(key);
        while st.order.len() > self.cap {
            if let Some(old) = st.order.pop_front() {
                if let Some(ip) = st.by_domain.remove(&old) {
                    st.by_ip.remove(&ip_key(self.to_ip(ip)));
                }
            }
        }
        vec![self.to_ip(v)]
    }

    /// 官方 `GetDomainFromFakeDNS`：不在池内或表里没有就回空串。
    pub(crate) fn get_domain(&self, ip: IpAddr) -> String {
        if !self.contains(ip) {
            return String::new();
        }
        let st = match self.state.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        st.by_ip.get(&ip_key(ip)).cloned().unwrap_or_default()
    }

    fn to_ip(&self, v: u128) -> IpAddr {
        if self.v6 {
            IpAddr::V6(Ipv6Addr::from(v))
        } else {
            IpAddr::V4(Ipv4Addr::from(v as u32))
        }
    }
}

/// 官方 `FakeDnsPoolMulti`：一个域名可以同时拿到 v4 / v6 两个假地址。
#[derive(Default)]
pub(crate) struct FakeDnsPools {
    pools: Vec<FakeDnsPool>,
}

impl FakeDnsPools {
    pub(crate) fn new(pools: Vec<FakeDnsPool>) -> Self {
        Self { pools }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.pools.is_empty()
    }

    pub(crate) fn any_contains(&self, ip: IpAddr) -> bool {
        self.pools.iter().any(|p| p.contains(ip))
    }

    pub(crate) fn get_fake_ip_for_domain3(
        &self,
        domain: &str,
        ipv4: bool,
        ipv6: bool,
    ) -> Vec<IpAddr> {
        let mut out = Vec::new();
        for p in &self.pools {
            out.extend(p.get_fake_ip_for_domain3(domain, ipv4, ipv6));
        }
        out
    }

    pub(crate) fn get_domain(&self, ip: IpAddr) -> String {
        for p in &self.pools {
            let d = p.get_domain(ip);
            if !d.is_empty() {
                return d;
            }
        }
        String::new()
    }

    /// 按 `fakeDns` 配置建池：对象或数组两种写法。
    pub(crate) fn from_config(v: &serde_json::Value) -> Result<Self, String> {
        let items: Vec<&serde_json::Value> = match v {
            serde_json::Value::Array(a) => a.iter().collect(),
            serde_json::Value::Object(_) => vec![v],
            _ => return Err("invalid fakedns config".to_string()),
        };
        let mut pools = Vec::new();
        for item in items {
            let obj = item
                .as_object()
                .ok_or_else(|| "fakedns 元素必须是对象".to_string())?;
            let ip_pool = obj
                .get("ipPool")
                .and_then(|x| x.as_str())
                .ok_or_else(|| "invalid fakeDNS setting".to_string())?;
            let size = obj.get("poolSize").and_then(|x| x.as_i64()).unwrap_or(0);
            // 官方 `Start`：`IpPool` 为空或 `LruSize == 0` 都是 invalid。
            if ip_pool.is_empty() || size == 0 {
                return Err("invalid fakeDNS setting".to_string());
            }
            pools.push(FakeDnsPool::new(ip_pool, size as usize)?);
        }
        Ok(Self { pools })
    }
}

fn touch(st: &mut PoolState, key: &str) {
    if let Some(pos) = st.order.iter().position(|k| k == key) {
        st.order.remove(pos);
    }
    st.order.push_back(key.to_string());
}

fn ip_key(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v) => v.octets().to_vec(),
        IpAddr::V6(v) => v.octets().to_vec(),
    }
}

fn prefix_len_of(cidr: &str, bits: u32) -> u32 {
    cidr.rsplit('/')
        .next()
        .and_then(|p| p.parse::<u32>().ok())
        .filter(|p| *p <= bits)
        .unwrap_or(bits)
}

/// 解析 `10.0.0.0/8` / `fc00::/18`，返回首地址数值与位宽。
fn parse_cidr(cidr: &str) -> Option<(u128, u32)> {
    let (addr, prefix) = cidr.split_once('/')?;
    let prefix: u32 = prefix.parse().ok()?;
    if let Ok(v4) = addr.parse::<Ipv4Addr>() {
        if prefix > 32 {
            return None;
        }
        let host_bits = 32 - prefix;
        let v = u32::from(v4);
        // `/0` 时 host_bits == 32，`u32 << 32` 在 debug 构建会溢出 panic、release 退化为
        // `<< 0`（静默算错 base）。与下方 IPv6 分支对齐：host 位占满时掩码直接取 0。
        let masked = if host_bits >= 32 {
            0
        } else {
            v & (u32::MAX << host_bits)
        };
        Some((masked as u128, 32))
    } else if let Ok(v6) = addr.parse::<Ipv6Addr>() {
        if prefix > 128 {
            return None;
        }
        let host_bits = 128 - prefix;
        let v = u128::from(v6);
        let masked = if host_bits >= 128 {
            0
        } else {
            v & (u128::MAX << host_bits)
        };
        Some((masked, 128))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_ip_is_stable_and_in_pool() {
        let p = FakeDnsPool::new("10.111.0.0/16", 65535).expect("池应能建起来");
        let first = p.get_fake_ip_for_domain3("a.example.com", true, false);
        assert_eq!(first.len(), 1);
        let ip = first[0];
        assert!(p.contains(ip), "假地址必须在池内：{ip}");
        assert_eq!(p.get_domain(ip), "a.example.com");
        // 再查一次必须回同一个地址（表命中）。
        assert_eq!(p.get_fake_ip("a.example.com"), vec![ip]);
        // 大小写与结尾点归一化。
        assert_eq!(p.get_fake_ip("A.Example.COM."), vec![ip]);
        // 另一个域名不会撞同一个地址。
        let other = p.get_fake_ip("b.example.com");
        assert_ne!(other[0], ip);
        assert_eq!(p.get_domain(other[0]), "b.example.com");
    }

    #[test]
    fn fake_ip_respects_query_family() {
        let v4 = FakeDnsPool::new("10.0.0.0/8", 1000).expect("v4 池");
        assert!(v4.get_fake_ip_for_domain3("x.test", false, true).is_empty());
        assert_eq!(v4.get_fake_ip_for_domain3("x.test", true, false).len(), 1);

        let v6 = FakeDnsPool::new("fc00::/18", 1000).expect("v6 池");
        assert!(v6.get_fake_ip_for_domain3("x.test", true, false).is_empty());
        let got = v6.get_fake_ip_for_domain3("x.test", false, true);
        assert_eq!(got.len(), 1);
        assert!(matches!(got[0], IpAddr::V6(_)));
        assert!(v6.contains(got[0]));
    }

    #[test]
    fn lru_size_must_be_smaller_than_subnet() {
        // /24 只有 256 个地址，log2(65536) = 16 >= 8，官方同样拒绝。
        assert_eq!(
            FakeDnsPool::new("10.0.0.0/24", 65536).err().as_deref(),
            Some("LRU size is bigger than subnet size")
        );
        assert!(FakeDnsPool::new("10.0.0.0/24", 100).is_ok());
        assert!(FakeDnsPool::new("not-a-cidr/8", 10).is_err());
    }

    #[test]
    fn lru_evicts_least_recently_used() {
        let p = FakeDnsPool::new("10.0.0.0/16", 2).expect("小池");
        let a = p.get_fake_ip("a.test")[0];
        let b = p.get_fake_ip("b.test")[0];
        // 再查一次 a：a 变成最近使用，b 变成最旧。
        assert_eq!(p.get_fake_ip("a.test"), vec![a]);
        let _c = p.get_fake_ip("c.test")[0];
        assert_eq!(p.get_domain(a), "a.test");
        assert_eq!(p.get_domain(b), "", "最旧的是 b，应被淘汰");
    }

    #[test]
    fn config_object_and_array() {
        let one = serde_json::json!({"ipPool": "10.0.0.0/8", "poolSize": 100});
        assert!(!FakeDnsPools::from_config(&one).expect("对象").is_empty());
        let many = serde_json::json!([
            {"ipPool": "10.0.0.0/8", "poolSize": 100},
            {"ipPool": "fc00::/18", "poolSize": 100}
        ]);
        let pools = FakeDnsPools::from_config(&many).expect("数组");
        let got = pools.get_fake_ip_for_domain3("x.test", true, true);
        assert_eq!(got.len(), 2);
        assert!(pools.any_contains(got[0]));
        // 缺 poolSize 即 invalid（官方 Start 期判据）。
        let bad = serde_json::json!({"ipPool": "10.0.0.0/8"});
        assert_eq!(
            FakeDnsPools::from_config(&bad).err().as_deref(),
            Some("invalid fakeDNS setting")
        );
    }

    #[test]
    fn v4_slash_zero_masks_base_without_shift_overflow() {
        // `/0` 曾让 `parse_cidr` 做 `u32 << 32`：debug 构建启动期直接 panic，绕过
        // run.rs 的干净退出路径；release 则静默把 base 算成未掩码的原始地址。
        let p = FakeDnsPool::new("10.0.0.0/0", 100).expect("/0 池不应 panic");
        // 掩码后 base 必须是 0，整个 v4 空间都在池内。
        assert!(p.contains(Ipv4Addr::new(8, 8, 8, 8).into()));
        assert!(p.contains(Ipv4Addr::new(0, 0, 0, 0).into()));
        let ip = p.get_fake_ip("slash-zero.test")[0];
        assert!(p.contains(ip));
        // v6 `/0` 同样不应溢出（回归对照）。
        let v6 = FakeDnsPool::new("::/0", 100).expect("v6 /0 池不应 panic");
        assert!(v6.contains("::1".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn parse_cidr_masks_and_validates() {
        // v4 主机位被清零。
        assert_eq!(parse_cidr("10.111.123.45/16"), Some((0x0a6f_0000, 32)));
        assert_eq!(parse_cidr("192.168.1.100/24"), Some((0xc0a8_0100, 32)));
        // /32 保留全部位，/0 归零。
        assert_eq!(parse_cidr("10.0.0.1/32"), Some((0x0a00_0001, 32)));
        assert_eq!(parse_cidr("10.0.0.0/0"), Some((0, 32)));
        // v6 掩码与位宽。
        let (base, bits) = parse_cidr("fc00::1/18").unwrap();
        assert_eq!(bits, 128);
        assert_eq!(base, 0xfc00_0000_0000_0000_0000_0000_0000_0000u128);
        assert_eq!(parse_cidr("::1/128"), Some((1, 128)));
        assert_eq!(parse_cidr("::/0"), Some((0, 128)));
        // 非法输入。
        assert!(parse_cidr("10.0.0.0/33").is_none()); // v4 前缀越界
        assert!(parse_cidr("fc00::/129").is_none()); // v6 前缀越界
        assert!(parse_cidr("10.0.0.0").is_none()); // 无斜杠
        assert!(parse_cidr("10.0.0.0/ab").is_none()); // 坏前缀
        assert!(parse_cidr("not-a-cidr/8").is_none()); // 坏地址
    }

    #[test]
    fn prefix_len_of_falls_back_to_bits() {
        assert_eq!(prefix_len_of("10.0.0.0/16", 32), 16);
        assert_eq!(prefix_len_of("fc00::/18", 128), 18);
        // 无斜杠、坏前缀、超位宽都回退到位宽。
        assert_eq!(prefix_len_of("10.0.0.0", 32), 32);
        assert_eq!(prefix_len_of("10.0.0.0/ab", 32), 32);
        assert_eq!(prefix_len_of("10.0.0.0/40", 32), 32);
        assert_eq!(prefix_len_of("fc00::/129", 128), 128);
    }

    #[test]
    fn ip_key_v4_v6_distinct() {
        assert_eq!(ip_key(Ipv4Addr::new(10, 0, 0, 1).into()), vec![10, 0, 0, 1]);
        let v6 = ip_key("::1".parse::<IpAddr>().unwrap());
        assert_eq!(v6.len(), 16);
        assert_eq!(v6[15], 1);
        assert!(v6[..15].iter().all(|&b| b == 0));
        // v4 与 v6 键长度不同，不会混淆。
        assert_ne!(
            ip_key(Ipv4Addr::new(0, 0, 0, 1).into()),
            ip_key("::1".parse::<IpAddr>().unwrap())
        );
    }

    #[test]
    fn touch_moves_to_tail_and_dedups() {
        let mut st = PoolState::default();
        st.order.push_back("a".into());
        st.order.push_back("b".into());
        st.order.push_back("c".into());
        touch(&mut st, "a");
        assert_eq!(st.order.iter().collect::<Vec<_>>(), vec![&"b", &"c", &"a"]);
        // 再次 touch 同一 key 不产生重复。
        touch(&mut st, "a");
        assert_eq!(st.order.iter().collect::<Vec<_>>(), vec![&"b", &"c", &"a"]);
        // 不存在的 key 直接追加到队尾。
        touch(&mut st, "x");
        assert_eq!(
            st.order.iter().collect::<Vec<_>>(),
            vec![&"b", &"c", &"a", &"x"]
        );
    }

    #[test]
    fn contains_pool_boundaries_and_family() {
        let v4 = FakeDnsPool::new("10.0.0.0/8", 100).unwrap();
        assert!(v4.contains(Ipv4Addr::new(10, 255, 255, 255).into()));
        assert!(!v4.contains(Ipv4Addr::new(11, 0, 0, 1).into()));
        // /30 池含 4 个地址（/32 时 rooms=0，任何 LRU 都无法建池）。
        let host = FakeDnsPool::new("10.0.0.0/30", 1).unwrap();
        assert!(host.contains(Ipv4Addr::new(10, 0, 0, 1).into()));
        assert!(host.contains(Ipv4Addr::new(10, 0, 0, 3).into()));
        assert!(!host.contains(Ipv4Addr::new(10, 0, 0, 4).into()));
        // v6 网段边界。
        let v6 = FakeDnsPool::new("fc00::/18", 100).unwrap();
        assert!(v6.contains("fc00::1".parse::<IpAddr>().unwrap()));
        assert!(!v6.contains("fd00::1".parse::<IpAddr>().unwrap()));
        // 跨族不匹配。
        assert!(!v4.contains("::1".parse::<IpAddr>().unwrap()));
        assert!(!v6.contains(Ipv4Addr::new(10, 0, 0, 1).into()));
    }

    #[test]
    fn get_domain_outside_pool_and_unassigned() {
        let p = FakeDnsPool::new("10.0.0.0/8", 100).unwrap();
        // 池外 IP 直接空串。
        assert_eq!(p.get_domain(Ipv4Addr::new(8, 8, 8, 8).into()), "");
        // 池内但未分配的 IP（表中无映射）也空串：用 /31 池动态取另一个地址。
        let small = FakeDnsPool::new("10.0.0.0/31", 1).unwrap();
        let ip = small.get_fake_ip("d.test")[0];
        let other: IpAddr = if ip == IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)) {
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
        } else {
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0))
        };
        assert_eq!(small.get_domain(other), "");
        assert_eq!(small.get_domain(ip), "d.test");
    }

    #[test]
    fn fake_dns_pools_config_errors_and_multi_pool_lookup() {
        // 非对象/数组的标量配置。
        assert_eq!(
            FakeDnsPools::from_config(&serde_json::json!("hello"))
                .err()
                .as_deref(),
            Some("invalid fakedns config")
        );
        assert_eq!(
            FakeDnsPools::from_config(&serde_json::json!(123))
                .err()
                .as_deref(),
            Some("invalid fakedns config")
        );
        // 数组元素非对象。
        assert_eq!(
            FakeDnsPools::from_config(&serde_json::json!([123]))
                .err()
                .as_deref(),
            Some("fakedns 元素必须是对象")
        );
        // 缺 ipPool / 空 ipPool / poolSize=0。
        assert_eq!(
            FakeDnsPools::from_config(&serde_json::json!({"poolSize": 100}))
                .err()
                .as_deref(),
            Some("invalid fakeDNS setting")
        );
        assert_eq!(
            FakeDnsPools::from_config(&serde_json::json!({"ipPool": "", "poolSize": 100}))
                .err()
                .as_deref(),
            Some("invalid fakeDNS setting")
        );
        assert_eq!(
            FakeDnsPools::from_config(&serde_json::json!({"ipPool": "10.0.0.0/8", "poolSize": 0}))
                .err()
                .as_deref(),
            Some("invalid fakeDNS setting")
        );
        // 坏 CIDR 错误透传。
        let err = match FakeDnsPools::from_config(
            &serde_json::json!({"ipPool": "bad/8", "poolSize": 100}),
        ) {
            Ok(_) => panic!("坏 CIDR 应报错"),
            Err(e) => e,
        };
        assert!(err.contains("Unable to parse CIDR"), "{err}");
        // 空 pools：is_empty 与 any_contains。
        let empty = FakeDnsPools::new(vec![]);
        assert!(empty.is_empty());
        assert!(!empty.any_contains(Ipv4Addr::new(10, 0, 0, 1).into()));
        // 多池 get_domain 跨池回退：v4 池与 v6 池，两个地址都能反查回域名。
        let pools = FakeDnsPools::new(vec![
            FakeDnsPool::new("10.0.0.0/8", 100).unwrap(),
            FakeDnsPool::new("fc00::/18", 100).unwrap(),
        ]);
        let got = pools.get_fake_ip_for_domain3("multi.test", true, true);
        assert_eq!(got.len(), 2);
        for ip in &got {
            assert_eq!(pools.get_domain(*ip), "multi.test");
        }
    }
}
