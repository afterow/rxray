//! Windows TUN 后端：动态加载 `wintun.dll`，管理适配器、会话与读写线程。
//!
//! 与官方 `proxy/tun/tun_windows.go` 对齐的部分：
//! - 适配器名即配置里的 `name`，隧道类型 `rxray`；
//! - `WintunGetAdapterLUID` 拿到的 LUID 同时用于系统地址/路由配置与 WFP 自身豁免；
//! - 读线程把 Wintun 收到的裸 IP 包注入 `l3stack`，写线程把回包交回 Wintun。
//!
//! 系统侧走 `netsh` / PowerShell（`New-NetIPAddress`、`New-NetRoute`、
//! `Set-DnsClientServerAddress`），适配器关闭时这些配置随接口一起消失，不需要
//! 单独回滚。WFP 规则在地址与路由就绪后安装。

#![allow(non_snake_case)]

use std::collections::HashSet;
use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::time::Duration;

use md5::{Digest, Md5};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError, HANDLE, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

use super::tun_wfp_win::{install, WfpGuard};
use crate::proto::l3stack;
use crate::*;

type Adapter = *mut c_void;
type Session = *mut c_void;

const WINTUN_CAPACITY: u32 = 0x80_0000;
const ERROR_NO_MORE_ITEMS: i32 = 259;
const WAIT_TIMEOUT_MS: u32 = 200;

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

struct Api {
    lib: HMODULE,
    create: unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> Adapter,
    open: unsafe extern "system" fn(*const u16) -> Adapter,
    close: unsafe extern "system" fn(Adapter),
    start_session: unsafe extern "system" fn(Adapter, u32) -> Session,
    end_session: unsafe extern "system" fn(Session),
    get_luid: unsafe extern "system" fn(Adapter, *mut u64),
    read_event: unsafe extern "system" fn(Session) -> HANDLE,
    receive: unsafe extern "system" fn(Session, *mut u32) -> *mut u8,
    release: unsafe extern "system" fn(Session, *const u8),
    allocate: unsafe extern "system" fn(Session, u32) -> *mut u8,
    send: unsafe extern "system" fn(Session, *const u8),
}

// SAFETY: 句柄与函数指针只在 Wintun 内部使用，跨线程调用是 Wintun 支持的。
unsafe impl Send for Api {}
unsafe impl Sync for Api {}

impl Drop for Api {
    fn drop(&mut self) {
        unsafe { FreeLibrary(self.lib) };
    }
}

fn sym<T>(lib: HMODULE, name: &str) -> Result<T, String> {
    let bytes: Vec<u8> = name.bytes().chain(std::iter::once(0)).collect();
    let p = unsafe { GetProcAddress(lib, bytes.as_ptr()) };
    match p {
        Some(f) => Ok(unsafe { std::mem::transmute_copy::<_, T>(&f) }),
        None => Err(format!("wintun.dll: missing symbol {name}")),
    }
}

/// 官方 `open()`：用 `md5(name)` 作为适配器 GUID，保证同名适配器跨进程稳定。
/// Windows GUID 的字段按小端存储，这里按 `from_u128` 的大端字段布局重排。
fn adapter_guid(name: &str) -> GUID {
    let d = Md5::digest(name.as_bytes());
    let data1 = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
    let data2 = u16::from_le_bytes([d[4], d[5]]);
    let data3 = u16::from_le_bytes([d[6], d[7]]);
    let data4 = u64::from_be_bytes([d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]]);
    GUID::from_u128(
        (data1 as u128) << 96 | (data2 as u128) << 80 | (data3 as u128) << 64 | data4 as u128,
    )
}

fn load_api() -> Result<Arc<Api>, String> {
    let name = wide("wintun.dll");
    let lib = unsafe { LoadLibraryW(name.as_ptr()) };
    if lib.is_null() {
        return Err(format!(
            "load wintun.dll failed: {} (place wintun.dll next to rxray.exe)",
            std::io::Error::last_os_error()
        ));
    }
    let api = Api {
        lib,
        create: sym(lib, "WintunCreateAdapter")?,
        open: sym(lib, "WintunOpenAdapter")?,
        close: sym(lib, "WintunCloseAdapter")?,
        start_session: sym(lib, "WintunStartSession")?,
        end_session: sym(lib, "WintunEndSession")?,
        get_luid: sym(lib, "WintunGetAdapterLUID")?,
        read_event: sym(lib, "WintunGetReadWaitEvent")?,
        receive: sym(lib, "WintunReceivePacket")?,
        release: sym(lib, "WintunReleaseReceivePacket")?,
        allocate: sym(lib, "WintunAllocateSendPacket")?,
        send: sym(lib, "WintunSendPacket")?,
    };
    Ok(Arc::new(api))
}

/// 适配器 + 会话 + 两个 IO 线程；`Drop` 先停线程再关会话与适配器。
pub(crate) struct WintunDevice {
    api: Arc<Api>,
    adapter: Adapter,
    session: Session,
    read_event: HANDLE,
    pub(crate) luid: u64,
    pub(crate) name: String,
    pub(crate) mtu: usize,
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl WintunDevice {
    pub(crate) fn open(name: &str, desc: &str, mtu: usize) -> Result<Self, String> {
        let api = load_api()?;
        let name_w = wide(name);
        let desc_w = wide(if desc.is_empty() { "rxray" } else { desc });
        let guid = adapter_guid(name);
        let adapter = unsafe { (api.open)(name_w.as_ptr()) };
        let adapter = if adapter.is_null() {
            unsafe { (api.create)(name_w.as_ptr(), desc_w.as_ptr(), &guid) }
        } else {
            adapter
        };
        if adapter.is_null() {
            return Err(format!(
                "Wintun adapter {name}: {}",
                std::io::Error::last_os_error()
            ));
        }
        let session = unsafe { (api.start_session)(adapter, WINTUN_CAPACITY) };
        if session.is_null() {
            let e = std::io::Error::last_os_error();
            unsafe { (api.close)(adapter) };
            return Err(format!("WintunStartSession: {e}"));
        }
        let read_event = unsafe { (api.read_event)(session) };
        let mut luid = 0u64;
        unsafe { (api.get_luid)(adapter, &mut luid) };
        if luid == 0 {
            unsafe {
                (api.end_session)(session);
                (api.close)(adapter);
            }
            return Err("WintunGetAdapterLUID returned 0".to_string());
        }
        Ok(WintunDevice {
            api,
            adapter,
            session,
            read_event,
            luid,
            name: name.to_string(),
            mtu,
            stop: Arc::new(AtomicBool::new(false)),
            threads: Vec::new(),
        })
    }

    fn spawn_reader(&mut self, l3: l3stack::L3Handle) {
        let api = self.api.clone();
        let session = self.session as usize;
        let event = self.read_event as usize;
        let stop = self.stop.clone();
        self.threads.push(std::thread::spawn(move || {
            let session = session as Session;
            let event = event as HANDLE;
            let mut buf = Vec::new();
            while !stop.load(Ordering::Relaxed) {
                let mut size = 0u32;
                let p = unsafe { (api.receive)(session, &mut size) };
                if !p.is_null() {
                    buf.clear();
                    buf.extend_from_slice(unsafe { std::slice::from_raw_parts(p, size as usize) });
                    unsafe { (api.release)(session, p) };
                    if !buf.is_empty() {
                        l3.inject(buf.clone());
                    }
                    continue;
                }
                let err = unsafe { GetLastError() } as i32;
                if err == ERROR_NO_MORE_ITEMS {
                    unsafe { WaitForSingleObject(event, WAIT_TIMEOUT_MS) };
                } else {
                    log_line(
                        LogLevel::Warning,
                        &format!("transport/internet/tun: WintunReceivePacket: error {err}"),
                    );
                    break;
                }
            }
        }));
    }

    fn spawn_writer(&mut self, rx: Receiver<Vec<u8>>) {
        let api = self.api.clone();
        let session = self.session as usize;
        let stop = self.stop.clone();
        let mtu = self.mtu;
        self.threads.push(std::thread::spawn(move || {
            let session = session as Session;
            let mut warned = false;
            while !stop.load(Ordering::Relaxed) {
                match rx.recv_timeout(Duration::from_millis(100)) {
                    Ok(pkt) => {
                        if pkt.len() > mtu {
                            if !warned {
                                warned = true;
                                log_line(
                                    LogLevel::Warning,
                                    &format!(
                                        "transport/internet/tun: drop {}B packet over mtu {mtu}",
                                        pkt.len()
                                    ),
                                );
                            }
                            continue;
                        }
                        let p = unsafe { (api.allocate)(session, pkt.len() as u32) };
                        if p.is_null() {
                            continue;
                        }
                        unsafe {
                            std::ptr::copy_nonoverlapping(pkt.as_ptr(), p, pkt.len());
                            (api.send)(session, p);
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
        }));
    }
}

// SAFETY: 设备归单个 tokio 任务所有；读写线程共享会话指针，Wintun 文档允许。
unsafe impl Send for WintunDevice {}

impl Drop for WintunDevice {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        unsafe {
            (self.api.end_session)(self.session);
            (self.api.close)(self.adapter);
        }
    }
}

/// 从 `gateway` 里拆出地址与前缀长度。
fn split_cidr(raw: &str) -> Option<(std::net::IpAddr, u8)> {
    match raw.rsplit_once('/') {
        Some((ip, len)) => Some((ip.parse().ok()?, len.parse().ok()?)),
        None => Some((raw.parse().ok()?, 0)),
    }
}

fn ps_quote(s: &str) -> String {
    s.replace('\'', "''")
}

/// 官方 `ipv6Off`：注册表 `DisabledComponents` 的 0x10 位表示非隧道接口关闭 IPv6。
fn ipv6_disabled() -> bool {
    let out = match Command::new("reg")
        .args([
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters",
            "/v",
            "DisabledComponents",
        ])
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => return false,
    };
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .find(|t| t.starts_with("0x") || t.starts_with("0X"))
        .and_then(|t| u32::from_str_radix(&t[2..], 16).ok())
        .map(|v| v & 0x10 != 0)
        .unwrap_or(false)
}

/// 当前 Windows 构建号；读不到时返回 0，按新系统处理。
fn windows_build() -> u32 {
    let out = match Command::new("reg")
        .args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "/v",
            "CurrentBuildNumber",
        ])
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => return 0,
    };
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .find(|t| t.chars().all(|c| c.is_ascii_digit()) && !t.is_empty())
        .and_then(|t| t.parse().ok())
        .unwrap_or(0)
}

/// 官方 `dnsClientUsesAnyPort`：用户是否给 `windnsclient` 指定了端口；
/// 指定了端口说明 DNS Client 会查非 53，旧系统也不能删这条规则。
fn dns_client_any_port(leaks: &[String]) -> bool {
    leaks.iter().any(|l| {
        let Some(rest) = l.strip_prefix("windnsclient") else {
            return false;
        };
        rest.starts_with('/')
    })
}

fn is_not_found(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    m.contains("not found")
        || m.contains("0x80070490")
        || m.contains("element not found")
        || msg.contains("找不到")
}

/// 官方对 `ERROR_NOT_FOUND` 最多重试 15 次、每次 1s；其他错误立即返回。
fn run_with_retry(program: &str, args: &[&str], what: &str) -> Result<(), String> {
    let mut last = String::new();
    for attempt in 0..16 {
        let out = Command::new(program)
            .args(args)
            .output()
            .map_err(|e| format!("{what}: {e}"))?;
        if out.status.success() {
            return Ok(());
        }
        last = format!(
            "{} {}",
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
        if attempt == 15 || !is_not_found(&last) {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    Err(format!("{what}: {last}"))
}

/// 地址、MTU、路由与 DNS 一次写入系统；适配器关闭时随接口清理。
fn apply_system(tun: &config::TunInbound) -> Result<(), String> {
    let name = ps_quote(&tun.name);
    let mut netsh = Vec::new();
    netsh.push(format!(
        "netsh interface ipv4 set subinterface \"{}\" mtu={} store=active",
        tun.name, tun.mtu
    ));
    // IPv6 只有在确实要配 IPv6 地址或路由时才动它：DisabledComponents 关掉
    // IPv6 的机器上，netsh 的 ipv6 子命令会失败，不应因此让整个 tun 起不来。
    let off6 = ipv6_disabled();
    let has6 = !off6
        && tun
            .gateway
            .iter()
            .chain(tun.auto_system_routing_table.iter())
            .filter_map(|r| split_cidr(r).map(|(ip, _)| ip))
            .any(|ip| ip.is_ipv6());
    if has6 {
        netsh.push(format!(
            "netsh interface ipv6 set subinterface \"{}\" mtu={} store=active",
            tun.name, tun.mtu
        ));
    }
    for cmd in netsh {
        let out = Command::new("cmd")
            .args(["/C", &cmd])
            .output()
            .map_err(|e| format!("{cmd}: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "{cmd}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }

    if tun.gateway.is_empty() && tun.auto_system_routing_table.is_empty() {
        return Ok(());
    }
    let route4 = tun
        .auto_system_routing_table
        .iter()
        .filter_map(|r| split_cidr(r).map(|(ip, _)| ip))
        .any(|ip| ip.is_ipv4());
    let route6 = !off6
        && tun
            .auto_system_routing_table
            .iter()
            .filter_map(|r| split_cidr(r).map(|(ip, _)| ip))
            .any(|ip| ip.is_ipv6());
    let mut script = String::from("$ErrorActionPreference='Stop'\n$WarningPreference='Continue'\n");
    let dns_quoted: Vec<String> = tun.dns.iter().map(|d| format!("'{d}'")).collect();
    let dns_v4 = tun
        .dns
        .iter()
        .find(|d| {
            d.parse::<std::net::IpAddr>()
                .map(|ip| ip.is_ipv4())
                .unwrap_or(false)
        })
        .map(|d| d.as_str())
        .unwrap_or("127.0.0.1");
    // 官方接口参数：关路由发现、关 DAD；有系统路由的族再关自动 metric 并设 0。
    // 这些 cmdlet 参数在各 Windows 版本上并非都可用，失败只告警，不阻断启动。
    script.push_str(&format!(
        "try {{ Set-NetIPInterface -InterfaceAlias '{name}' -AddressFamily IPv4 -RouterDiscovery Disabled -DadTransmits 0 -ErrorAction Stop"
    ));
    if route4 {
        script.push_str(" -AutomaticMetric Disabled -InterfaceMetric 0");
    }
    script.push_str(" | Out-Null } catch { Write-Warning \"ipv4 interface params: $_\" }\n");
    if !off6 {
        script.push_str(&format!(
            "try {{ Set-NetIPInterface -InterfaceAlias '{name}' -AddressFamily IPv6 -RouterDiscovery Disabled -DadTransmits 0 -ErrorAction Stop"
        ));
        if route6 {
            script.push_str(" -AutomaticMetric Disabled -InterfaceMetric 0");
        }
        script.push_str(" | Out-Null } catch { Write-Warning \"ipv6 interface params: $_\" }\n");
    }
    // 官方 `disableDNSRegistration`：不让接口地址通过动态 DNS 注册到域控。
    // 这里走 `Set-DnsClient`，失败只告警。
    if dns_quoted.is_empty() {
        script.push_str(&format!(
            "try {{ Set-DnsClient -InterfaceAlias '{name}' -RegisterThisConnectionsAddress $false -ErrorAction Stop | Out-Null }} catch {{ Write-Warning \"dns registration: $_\" }}\n"
        ));
    } else {
        // 旧系统没有 `Set-DnsClient` 的注册开关时走 netsh；netsh 只能连同 IPv4 DNS
        // 一起设，设完再把配置里的 DNS 全量写回。
        script.push_str(&format!(
            "try {{ Set-DnsClient -InterfaceAlias '{name}' -RegisterThisConnectionsAddress $false -ErrorAction Stop | Out-Null }} catch {{\n  Write-Warning \"dns registration: $_\"\n  try {{\n    $idx=(Get-NetAdapter -InterfaceAlias '{name}' -ErrorAction Stop).ifIndex\n    netsh interface ipv4 set dnsservers name=$idx source=static address='{dns_v4}' register=none validate=no | Out-Null\n    Set-DnsClientServerAddress -InterfaceAlias '{name}' -ServerAddresses @({}) | Out-Null\n  }} catch {{ Write-Warning \"dns registration fallback: $_\" }}\n}}\n",
            dns_quoted.join(",")
        ));
    }
    for raw in &tun.gateway {
        let (ip, len) = split_cidr(raw).ok_or_else(|| format!("bad gateway {raw}"))?;
        if off6 && ip.is_ipv6() {
            log_line(
                LogLevel::Warning,
                "[tun] ignore IPv6 gateway: DisabledComponents turns IPv6 off",
            );
            continue;
        }
        let family = if ip.is_ipv4() { "IPv4" } else { "IPv6" };
        script.push_str(&format!(
            "Get-NetIPAddress -InterfaceAlias '{name}' -AddressFamily {family} -IPAddress '{ip}' -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue\n"
        ));
        script.push_str(&format!(
            "New-NetIPAddress -InterfaceAlias '{name}' -AddressFamily {family} -IPAddress '{ip}' -PrefixLength {len} | Out-Null\n"
        ));
    }
    // 官方按 `RouteData` 去重后写入；这里按 CIDR 文本去重，避免重复下发。
    let mut seen = HashSet::new();
    for raw in &tun.auto_system_routing_table {
        if !seen.insert(raw.clone()) {
            continue;
        }
        let (ip, len) = split_cidr(raw).ok_or_else(|| format!("bad route {raw}"))?;
        if off6 && ip.is_ipv6() {
            log_line(
                LogLevel::Warning,
                "[tun] ignore IPv6 route: DisabledComponents turns IPv6 off",
            );
            continue;
        }
        let family = if ip.is_ipv4() { "IPv4" } else { "IPv6" };
        let next = if ip.is_ipv4() { "0.0.0.0" } else { "::" };
        script.push_str(&format!(
            "Get-NetRoute -InterfaceAlias '{name}' -AddressFamily {family} -DestinationPrefix '{ip}/{len}' -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue\n"
        ));
        script.push_str(&format!(
            "New-NetRoute -InterfaceAlias '{name}' -AddressFamily {family} -DestinationPrefix '{ip}/{len}' -NextHop '{next}' -RouteMetric 0 | Out-Null\n"
        ));
    }
    if !tun.dns.is_empty() {
        // 官方 Windows 分支用配置里的 `dns` 列表，不是 `gateway+1`；
        // 这些地址必须落在 `gateway`/`autoSystemRoutingTable` 覆盖范围内，
        // 否则 WFP 的 systemDNS 规则会把它挡在外面。
        let list: Vec<String> = tun.dns.iter().map(|d| format!("'{d}'")).collect();
        script.push_str(&format!(
            "Set-DnsClientServerAddress -InterfaceAlias '{name}' -ServerAddresses @({}) | Out-Null\n",
            list.join(",")
        ));
        script.push_str("Clear-DnsClientCache | Out-Null\n");
    }
    run_with_retry(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
        "system config",
    )
}

fn flush_dns_cache() {
    let _ = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Clear-DnsClientCache",
        ])
        .output();
}

/// 官方 `dnsOutsideTUN`：DNS 地址不在 gateway/路由覆盖范围内时，查询会被
/// WFP 的 systemDNS 规则挡掉，启动阶段打 warning 提醒配置有问题。
fn warn_dns_outside(tun: &config::TunInbound) {
    let prefixes: Vec<super::tun_wfp::Prefix> = tun
        .gateway
        .iter()
        .chain(tun.auto_system_routing_table.iter())
        .filter_map(|r| super::tun_wfp::Prefix::parse(r))
        .collect();
    for raw in &tun.dns {
        let Ok(ip) = raw.parse::<std::net::IpAddr>() else {
            continue;
        };
        if !prefixes.iter().any(|p| p.contains(ip)) {
            log_line(
                LogLevel::Warning,
                &format!(
                    "transport/internet/tun: DNS {ip} is in neither gateway nor autoSystemRoutingTable; WFP will block it"
                ),
            );
        }
    }
}

/// Windows 的 tun 任务：适配器与系统配置的生命周期都挂在返回的 future 上。
pub(crate) async fn start(
    ctx: Arc<Ctx>,
    tun: config::TunInbound,
    tag: &str,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let mut dev = WintunDevice::open(&tun.name, &tun.desc, tun.mtu as usize)?;
    apply_system(&tun)?;
    let route4 = tun
        .gateway
        .iter()
        .chain(tun.auto_system_routing_table.iter())
        .filter_map(|r| split_cidr(r).map(|(ip, _)| ip))
        .any(|ip| ip.is_ipv4());
    let route6 = !ipv6_disabled()
        && tun
            .gateway
            .iter()
            .chain(tun.auto_system_routing_table.iter())
            .filter_map(|r| split_cidr(r).map(|(ip, _)| ip))
            .any(|ip| ip.is_ipv6());
    let wfp: Option<WfpGuard> = if tun.auto_system_wfp_block_leak.is_empty() {
        None
    } else {
        let mut leaks = tun.auto_system_wfp_block_leak.clone();
        // Windows 11 / Server 2022 之前 DNS Client 只查 53，`windnsclient`
        // 单独那条规则没有意义（`dns` 已覆盖 53）；用户显式给了端口时保留。
        let build = windows_build();
        if build > 0 && build < 22000 && !dns_client_any_port(&leaks) {
            leaks.retain(|l| !l.starts_with("windnsclient"));
            log_line(
                LogLevel::Info,
                "transport/internet/tun: windnsclient skipped on pre-Windows 11",
            );
        }
        let guard = install(&leaks, dev.luid, route4, route6)?;
        warn_dns_outside(&tun);
        Some(guard)
    };
    log_line(
        LogLevel::Info,
        &format!(
            "transport/internet/tun: created Wintun adapter {} (luid={}, mtu={})",
            dev.name, dev.luid, tun.mtu
        ),
    );
    let tun_dns_set = !tun.dns.is_empty();
    let tag = tag.to_string();
    Ok(tokio::spawn(async move {
        if let Err(e) = run(ctx, &mut dev, tag).await {
            eprintln!("rxray: tun inbound: {e}");
        }
        drop(wfp);
        drop(dev);
        if tun_dns_set {
            flush_dns_cache();
        }
    }))
}

async fn run(ctx: Arc<Ctx>, dev: &mut WintunDevice, tag: String) -> Result<(), String> {
    let (l3, mut reply_rx) = l3stack::start(
        ctx,
        l3stack::L3Config {
            mtu: dev.mtu.max(576),
            local_addrs: Vec::new(),
            inbound_tag: tag,
        },
    );
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    dev.spawn_reader(l3.clone());
    dev.spawn_writer(rx);
    loop {
        match reply_rx.recv().await {
            Some(pkt) => {
                let _ = tx.send(pkt);
            }
            None => return Err("l3 stack stopped".to_string()),
        }
    }
}
