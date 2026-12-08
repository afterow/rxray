//! Windows WFP 执行器：把 [`tun_wfp::plan_block`] 的 `FilterSpec` 装进一个
//! 动态 WFP 会话（进程退出或 `Drop` 时 Windows 自动删除规则）。
//!
//! 这里只负责 FFI；LUID 由 Wintun 适配器给出，TUN 启动时调用 `install`。
//!
//! Wintun 后端落地前 `install` 暂无调用方，先允许死代码。

#![allow(dead_code)]

use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{LocalFree, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::{GetSecurityDescriptorLength, PSECURITY_DESCRIPTOR};

use super::tun_wfp::{plan_block, Action, Cond, FilterSpec, Layer, Prefix};

const RPC_C_AUTHN_WINNT: u32 = 10;
const SDDL_REVISION_1: u32 = 1;
const DNS_CLIENT_SDDL: &str =
    "O:SYG:SYD:(A;;CCRC;;;S-1-5-80-859482183-879914841-863379149-1145462774-2388618682)";

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn guid_random() -> GUID {
    let mut b = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    // RFC 4122 version 4 / variant 1，`from_u128` 按大端字段布局解释。
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&b);
    GUID::from_u128(u128::from_be_bytes(bytes))
}

fn check(status: u32, what: &str) -> Result<(), String> {
    if status == 0 {
        Ok(())
    } else {
        Err(format!("{what} failed: 0x{status:08x}"))
    }
}

/// 持有 engine handle；`Drop` 关闭动态会话，规则随之删除。
pub(crate) struct WfpGuard(HANDLE);

// SAFETY: engine handle 只在 `Drop` 里关闭一次，随 tun 任务整体迁移线程。
unsafe impl Send for WfpGuard {}

impl Drop for WfpGuard {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.0) };
    }
}

/// 条件值的所有权：指针型字段必须指向稳定的堆地址，直到 `FwpmFilterAdd0` 返回。
enum Val {
    U8(u8),
    U16(u16),
    U32(u32),
    U64(Box<u64>),
    V4(Box<FWP_V4_ADDR_AND_MASK>),
    V6(Box<FWP_V6_ADDR_AND_MASK>),
    B16(Box<FWP_BYTE_ARRAY16>),
    Range(Box<FWP_RANGE0>),
    Blob(*const FWP_BYTE_BLOB),
}

struct OwnedCond {
    cond: FWPM_FILTER_CONDITION0,
    _val: Val,
}

fn value_of(val: &Val) -> FWP_CONDITION_VALUE0 {
    let anonymous = match val {
        Val::U8(v) => FWP_CONDITION_VALUE0_0 { uint8: *v },
        Val::U16(v) => FWP_CONDITION_VALUE0_0 { uint16: *v },
        Val::U32(v) => FWP_CONDITION_VALUE0_0 { uint32: *v },
        Val::U64(v) => FWP_CONDITION_VALUE0_0 {
            uint64: &**v as *const u64 as *mut u64,
        },
        Val::V4(v) => FWP_CONDITION_VALUE0_0 {
            v4AddrMask: &**v as *const _ as *mut _,
        },
        Val::V6(v) => FWP_CONDITION_VALUE0_0 {
            v6AddrMask: &**v as *const _ as *mut _,
        },
        Val::B16(v) => FWP_CONDITION_VALUE0_0 {
            byteArray16: &**v as *const _ as *mut _,
        },
        Val::Range(v) => FWP_CONDITION_VALUE0_0 {
            rangeValue: &**v as *const _ as *mut _,
        },
        Val::Blob(p) => FWP_CONDITION_VALUE0_0 {
            byteBlob: *p as *mut _,
        },
    };
    let r#type = match val {
        Val::U8(_) => FWP_UINT8,
        Val::U16(_) => FWP_UINT16,
        Val::U32(_) => FWP_UINT32,
        Val::U64(_) => FWP_UINT64,
        Val::V4(_) => FWP_V4_ADDR_MASK,
        Val::V6(_) => FWP_V6_ADDR_MASK,
        Val::B16(_) => FWP_BYTE_ARRAY16_TYPE,
        Val::Range(_) => FWP_RANGE_TYPE,
        Val::Blob(_) => FWP_BYTE_BLOB_TYPE,
    };
    FWP_CONDITION_VALUE0 {
        r#type,
        Anonymous: anonymous,
    }
}

fn owned(field: GUID, match_type: FWP_MATCH_TYPE, val: Val) -> OwnedCond {
    let condition_value = value_of(&val);
    OwnedCond {
        cond: FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: match_type,
            conditionValue: condition_value,
        },
        _val: val,
    }
}

fn prefix_cond(p: Prefix, ipv6: bool) -> OwnedCond {
    if ipv6 {
        let (addr, prefix_length) = p.v6_addr_mask().expect("IPv6 prefix");
        owned(
            FWPM_CONDITION_IP_REMOTE_ADDRESS,
            FWP_MATCH_EQUAL,
            Val::V6(Box::new(FWP_V6_ADDR_AND_MASK {
                addr,
                prefixLength: prefix_length,
            })),
        )
    } else {
        let (addr, mask) = p.v4_addr_mask().expect("IPv4 prefix");
        owned(
            FWPM_CONDITION_IP_REMOTE_ADDRESS,
            FWP_MATCH_EQUAL,
            Val::V4(Box::new(FWP_V4_ADDR_AND_MASK { addr, mask })),
        )
    }
}

fn translate(
    spec: &FilterSpec,
    luid: u64,
    app_id: *const FWP_BYTE_BLOB,
    sid: Option<*const FWP_BYTE_BLOB>,
) -> Vec<OwnedCond> {
    let ipv6 = matches!(spec.layer, Layer::AuthConnectV6 | Layer::RecvAcceptV6);
    let mut out = Vec::new();
    for c in &spec.conditions {
        out.push(match c {
            Cond::Protocol(v) => owned(FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL, Val::U8(*v)),
            Cond::LocalPort(v) => {
                owned(FWPM_CONDITION_IP_LOCAL_PORT, FWP_MATCH_EQUAL, Val::U16(*v))
            }
            Cond::RemotePort(v) => {
                owned(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, Val::U16(*v))
            }
            Cond::RemotePortRange(low, high) => owned(
                FWPM_CONDITION_IP_REMOTE_PORT,
                FWP_MATCH_RANGE,
                Val::Range(Box::new(FWP_RANGE0 {
                    valueLow: FWP_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_VALUE0_0 { uint16: *low },
                    },
                    valueHigh: FWP_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_VALUE0_0 { uint16: *high },
                    },
                })),
            ),
            Cond::RemoteAddr(p) => prefix_cond(*p, ipv6),
            Cond::RemoteAddr16(bytes) => owned(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_MATCH_EQUAL,
                Val::B16(Box::new(FWP_BYTE_ARRAY16 {
                    byteArray16: *bytes,
                })),
            ),
            Cond::LocalInterface(v) => owned(
                FWPM_CONDITION_IP_LOCAL_INTERFACE,
                FWP_MATCH_EQUAL,
                Val::U64(Box::new(*v)),
            ),
            Cond::NexthopInterface(v) => owned(
                FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
                FWP_MATCH_EQUAL,
                Val::U64(Box::new(*v)),
            ),
            Cond::ArrivalInterface(v) => owned(
                FWPM_CONDITION_IP_ARRIVAL_INTERFACE,
                FWP_MATCH_EQUAL,
                Val::U64(Box::new(*v)),
            ),
            Cond::Loopback => owned(
                FWPM_CONDITION_FLAGS,
                FWP_MATCH_FLAGS_ALL_SET,
                Val::U32(FWP_CONDITION_FLAG_IS_LOOPBACK),
            ),
            Cond::SelfAppId => owned(
                FWPM_CONDITION_ALE_APP_ID,
                FWP_MATCH_EQUAL,
                Val::Blob(app_id),
            ),
            Cond::DnsClientSid => owned(
                FWPM_CONDITION_ALE_USER_ID,
                FWP_MATCH_EQUAL,
                Val::Blob(sid.expect("DNS Client SID prechecked")),
            ),
        });
        let _ = luid;
    }
    out
}

/// 安装规则；失败时回滚事务并关闭 engine（不留下半个子层）。
pub(crate) fn install(
    leaks: &[String],
    luid: u64,
    route4: bool,
    route6: bool,
) -> Result<WfpGuard, String> {
    let specs = plan_block(leaks, luid, route4, route6);
    let needs_sid = specs
        .iter()
        .any(|s| s.conditions.iter().any(|c| matches!(c, Cond::DnsClientSid)));

    let mut session = FWPM_SESSION0::default();
    let name = wide("rxray TUN");
    session.displayData.name = name.as_ptr() as *mut u16;
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    let mut engine: HANDLE = std::ptr::null_mut();
    check(
        unsafe {
            FwpmEngineOpen0(
                std::ptr::null(),
                RPC_C_AUTHN_WINNT,
                std::ptr::null(),
                &session,
                &mut engine,
            )
        },
        "FwpmEngineOpen0",
    )?;

    let guard = WfpGuard(engine);
    check(
        unsafe { FwpmTransactionBegin0(engine, 0) },
        "FwpmTransactionBegin0",
    )?;

    let result = (|| -> Result<(), String> {
        let mut sub = FWPM_SUBLAYER0::default();
        sub.displayData.name = name.as_ptr() as *mut u16;
        sub.weight = 0xffff;
        sub.subLayerKey = guid_random();
        check(
            unsafe { FwpmSubLayerAdd0(engine, &sub, std::ptr::null_mut()) },
            "FwpmSubLayerAdd0",
        )?;

        let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let exe_w: Vec<u16> = exe
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut app_id: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        check(
            unsafe { FwpmGetAppIdFromFileName0(exe_w.as_ptr(), &mut app_id) },
            "FwpmGetAppIdFromFileName0",
        )?;

        let sid_blob = if needs_sid {
            let sddl = wide(DNS_CLIENT_SDDL);
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW failed".to_string(),
                );
            }
            Some(Box::new(FWP_BYTE_BLOB {
                size: unsafe { GetSecurityDescriptorLength(sd) },
                data: sd as *mut u8,
            }))
        } else {
            None
        };
        let sid_ptr = sid_blob.as_ref().map(|b| &**b as *const FWP_BYTE_BLOB);

        for spec in &specs {
            if spec
                .conditions
                .iter()
                .any(|c| matches!(c, Cond::DnsClientSid))
                && sid_ptr.is_none()
            {
                return Err("DNS Client SID unavailable".to_string());
            }
            let conds = translate(spec, luid, app_id, sid_ptr);
            let name = wide(&spec.name);
            let mut filter = FWPM_FILTER0::default();
            filter.displayData.name = name.as_ptr() as *mut u16;
            filter.flags = spec.flags;
            filter.layerKey = layer_guid(spec.layer);
            filter.subLayerKey = sub.subLayerKey;
            filter.weight = FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: spec.weight },
            };
            filter.action = FWPM_ACTION0 {
                r#type: match spec.action {
                    Action::Block => FWP_ACTION_BLOCK,
                    Action::Permit => FWP_ACTION_PERMIT,
                },
                Anonymous: FWPM_ACTION0_0 {
                    filterType: GUID::from_u128(0),
                },
            };
            filter.numFilterConditions = conds.len() as u32;
            filter.filterCondition = if conds.is_empty() {
                std::ptr::null_mut()
            } else {
                conds.as_ptr() as *mut FWPM_FILTER_CONDITION0
            };
            check(
                unsafe {
                    FwpmFilterAdd0(engine, &filter, std::ptr::null_mut(), std::ptr::null_mut())
                },
                &format!("FwpmFilterAdd0 ({})", spec.name),
            )?;
        }

        if !app_id.is_null() {
            unsafe { FwpmFreeMemory0(&mut app_id as *mut _ as *mut *mut c_void) };
        }
        if let Some(sd) = sid_blob.as_ref() {
            unsafe { LocalFree(sd.data as *mut c_void) };
        }
        Ok(())
    })();

    match result {
        Ok(()) => {
            check(
                unsafe { FwpmTransactionCommit0(engine) },
                "FwpmTransactionCommit0",
            )?;
            Ok(guard)
        }
        Err(e) => {
            unsafe { FwpmTransactionAbort0(engine) };
            Err(e)
        }
    }
}

fn layer_guid(layer: Layer) -> GUID {
    match layer {
        Layer::AuthConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Layer::RecvAcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        Layer::AuthConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        Layer::RecvAcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    }
}
