//! freedom 出站的 UDP 噪声注入（官方 `proxy/freedom/freedom.go` 的 `NoisePacketWriter`）。
//!
//! 官方在 freedom 出站的**第一条 UDP 写**之前，按 `noises[]` 逐个发噪声包：
//! - `applyTo`（`ip` / `ipv4` / `ipv6`）按目标地址族过滤；
//! - `packet` 非空时用固定字节（`str`/`hex`/`base64`），否则随机 `[lengthMin, lengthMax]` 字节；
//! - 每个噪声包发完按 `[delayMin, delayMax]` 毫秒随机等待；
//! - 目标端口是 53（DNS）时整段跳过。
//!
//! 官方是「每个出站连接的首写」：rxray 的 UDP 直连按目标建会话，所以等价于「每个新
//! 目标的第一个包之前」。

use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApplyTo {
    /// 官方 `applyTo: "ip"`（也接受 `""` 与 `all`）。
    #[default]
    All,
    V4,
    V6,
}

impl ApplyTo {
    pub fn parse(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "ipv4" => ApplyTo::V4,
            "ipv6" => ApplyTo::V6,
            _ => ApplyTo::All,
        }
    }

    fn matches(self, ip: IpAddr) -> bool {
        match self {
            ApplyTo::All => true,
            ApplyTo::V4 => ip.is_ipv4(),
            ApplyTo::V6 => ip.is_ipv6(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NoiseCfg {
    pub apply_to: ApplyTo,
    pub packet: Option<Vec<u8>>,
    pub len_min: u64,
    pub len_max: u64,
    pub delay_min: u64,
    pub delay_max: u64,
}

impl NoiseCfg {
    /// 该噪声对目标地址生效时返回要发送的字节；`applyTo` 不匹配返回 `None`。
    pub fn payload_for(&self, ip: IpAddr) -> Option<Vec<u8>> {
        if !self.apply_to.matches(ip) {
            return None;
        }
        if let Some(p) = &self.packet {
            return Some(p.clone());
        }
        let n = super::freedom_fragment::rand_between(self.len_min as i64, self.len_max as i64)
            .max(0) as usize;
        let mut out = vec![0u8; n];
        use rand::RngCore as _;
        rand::thread_rng().fill_bytes(&mut out);
        Some(out)
    }

    pub fn delay_ms(&self) -> u64 {
        if self.delay_min == 0 && self.delay_max == 0 {
            return 0;
        }
        super::freedom_fragment::rand_between(self.delay_min as i64, self.delay_max as i64).max(0)
            as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(apply: ApplyTo, packet: Option<Vec<u8>>, len: (u64, u64)) -> NoiseCfg {
        NoiseCfg {
            apply_to: apply,
            packet,
            len_min: len.0,
            len_max: len.1,
            delay_min: 0,
            delay_max: 0,
        }
    }

    #[test]
    fn apply_to_filters_by_family() {
        let v4 = cfg(ApplyTo::V4, Some(b"x".to_vec()), (0, 0));
        assert!(v4.payload_for("1.2.3.4".parse().unwrap()).is_some());
        assert!(v4.payload_for("::1".parse().unwrap()).is_none());
        let all = cfg(ApplyTo::All, Some(b"x".to_vec()), (0, 0));
        assert!(all.payload_for("::1".parse().unwrap()).is_some());
    }

    #[test]
    fn fixed_packet_vs_random_length() {
        let fixed = cfg(ApplyTo::All, Some(b"hello".to_vec()), (0, 0));
        assert_eq!(
            fixed.payload_for("1.1.1.1".parse().unwrap()).unwrap(),
            b"hello"
        );
        let rnd = cfg(ApplyTo::All, None, (7, 7));
        assert_eq!(
            rnd.payload_for("1.1.1.1".parse().unwrap()).unwrap().len(),
            7
        );
        let mut r = cfg(ApplyTo::All, None, (3, 5));
        r.delay_min = 10;
        r.delay_max = 10;
        assert_eq!(r.delay_ms(), 10);
    }

    #[test]
    fn apply_to_parse_table() {
        assert_eq!(ApplyTo::parse("ipv4"), ApplyTo::V4);
        assert_eq!(ApplyTo::parse("IPv4"), ApplyTo::V4, "大小写不敏感");
        assert_eq!(ApplyTo::parse("IPV6"), ApplyTo::V6);
        assert_eq!(ApplyTo::parse("ipv6"), ApplyTo::V6);
        // 官方 "ip"、空串、"all" 与未知值都回退 All。
        assert_eq!(ApplyTo::parse("ip"), ApplyTo::All);
        assert_eq!(ApplyTo::parse("all"), ApplyTo::All);
        assert_eq!(ApplyTo::parse(""), ApplyTo::All);
        assert_eq!(ApplyTo::parse("weird"), ApplyTo::All);
    }

    #[test]
    fn apply_to_filters_all_families() {
        let v4 = cfg(ApplyTo::V4, Some(b"x".to_vec()), (0, 0));
        assert!(v4.payload_for("1.2.3.4".parse().unwrap()).is_some());
        assert!(v4.payload_for("::1".parse().unwrap()).is_none());

        let v6 = cfg(ApplyTo::V6, Some(b"x".to_vec()), (0, 0));
        assert!(v6.payload_for("::1".parse().unwrap()).is_some());
        assert!(v6.payload_for("1.2.3.4".parse().unwrap()).is_none());

        let all = cfg(ApplyTo::All, Some(b"x".to_vec()), (0, 0));
        assert!(all.payload_for("1.2.3.4".parse().unwrap()).is_some());
        assert!(all.payload_for("::1".parse().unwrap()).is_some());
    }

    #[test]
    fn delay_ms_zero_when_both_bounds_zero() {
        // 双零走快速路径，不调用随机数。
        let c = cfg(ApplyTo::All, None, (0, 0));
        assert_eq!(c.delay_ms(), 0);
    }

    #[test]
    fn random_packet_empty_when_length_bounds_zero() {
        let c = cfg(ApplyTo::All, None, (0, 0));
        let p = c.payload_for("1.1.1.1".parse().unwrap()).unwrap();
        assert!(p.is_empty(), "长度上下界均为 0 时生成空噪声包");
    }

    #[test]
    fn default_cfg_matches_all_and_zero_bounds() {
        let c = NoiseCfg::default();
        assert_eq!(c.apply_to, ApplyTo::All);
        assert!(c.packet.is_none());
        assert_eq!(c.len_min, 0);
        assert_eq!(c.len_max, 0);
        assert_eq!(c.delay_min, 0);
        assert_eq!(c.delay_max, 0);
        assert_eq!(c.delay_ms(), 0);
        // 默认配置对任意地址族都生效，生成空包。
        let p = c.payload_for("::1".parse().unwrap()).unwrap();
        assert!(p.is_empty());
    }
}
