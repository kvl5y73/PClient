use std::io;
use std::net::SocketAddr;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};

use anyhow::{Context, ensure};
use pclient_core::Ipv6Mode;
use windows_sys::Win32::Foundation::{
    FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, HANDLE, LocalFree,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::core::GUID;

use super::TunnelId;

const PROVIDER: GUID = GUID::from_u128(0xd9faeae0_0487_4350_95d1_89a61c5449bb);
const SUBLAYER: GUID = GUID::from_u128(0x3569ae91_f365_45c1_9145_12ce495d9d0b);
const FILTER_KEY: u128 = 0xd60ba54b_6a3e_4665_861c_a86e0ae00000;
const TCP: u8 = 6;
const UDP: u8 = 17;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Connect,
    Receive,
    Transport,
    Packet,
    Forward,
}

const LAYERS: [(Stage, GUID, GUID); 5] = [
    (
        Stage::Connect,
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    ),
    (
        Stage::Receive,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    ),
    (
        Stage::Transport,
        FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
        FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
    ),
    (
        Stage::Packet,
        FWPM_LAYER_OUTBOUND_IPPACKET_V4,
        FWPM_LAYER_OUTBOUND_IPPACKET_V6,
    ),
    (
        Stage::Forward,
        FWPM_LAYER_IPFORWARD_V4,
        FWPM_LAYER_IPFORWARD_V6,
    ),
];

const BLOCK: u128 = 0;
const BOOT: u128 = 1;
const LOOPBACK: u128 = 2;
const DHCP: u128 = 3;
const ENTRY: u128 = 4;
const TUN_TCP: u128 = 5;
const TUN_UDP_DNS: u128 = 6;
const TUN_TCP_DNS: u128 = 7;

/// Boot and persistent blocks are independent WFP objects. All tunnel and
/// proxy permits are dynamic and disappear when the service session dies.
pub struct Firewall {
    permits: Option<Engine>,
    expected_permits: Vec<GUID>,
}

impl Firewall {
    pub fn new() -> anyhow::Result<Self> {
        Engine::open(false)?;
        Ok(Self {
            permits: None,
            expected_permits: Vec::new(),
        })
    }

    pub fn armed(&self) -> anyhow::Result<bool> {
        let engine = Engine::open(false)?;
        for (index, stage, _, _) in layers() {
            if engine.exists(key(index, BLOCK))?
                || (matches!(stage, Stage::Packet | Stage::Forward)
                    && engine.exists(key(index, BOOT))?)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn apply(
        &mut self,
        endpoint: Option<SocketAddr>,
        tunnel: Option<TunnelId>,
        ipv6: Ipv6Mode,
    ) -> anyhow::Result<()> {
        self.permits = None;
        self.expected_permits.clear();
        let kernel = Engine::open(false)?;
        kernel
            .transaction(|| {
                kernel.ensure_provider()?;
                for (index, stage, layer, v6) in layers() {
                    let persistent = FWPM_FILTER_FLAG_PERSISTENT;
                    kernel.install_static(key(index, BLOCK), layer, persistent, false, &mut [])?;
                    if stage != Stage::Forward {
                        kernel.install_static(
                            key(index, LOOPBACK),
                            layer,
                            persistent,
                            true,
                            &mut [loopback(FWP_MATCH_FLAGS_ANY_SET)],
                        )?;
                        if !v6 {
                            kernel.install_static(
                                key(index, DHCP),
                                layer,
                                persistent,
                                true,
                                &mut dhcp(stage),
                            )?;
                        }
                    }
                    if matches!(stage, Stage::Packet | Stage::Forward) {
                        let mut not_loopback = [loopback(FWP_MATCH_FLAGS_NONE_SET)];
                        let conditions: &mut [_] = if stage == Stage::Packet {
                            &mut not_loopback
                        } else {
                            &mut []
                        };
                        kernel.install_static(
                            key(index, BOOT),
                            layer,
                            FWPM_FILTER_FLAG_BOOTTIME,
                            false,
                            conditions,
                        )?;
                    }
                }
                Ok(())
            })
            .context("installing persistent WFP block")?;
        if endpoint.is_none() && tunnel.is_none() {
            return Ok(());
        }

        let engine = Engine::open(true)?;
        let app = AppId::current()?;
        let mut system = SystemUser::new()?;
        let mut keys = Vec::new();
        engine
            .transaction(|| {
                for (index, stage, layer, v6) in layers() {
                    let mut permit = |kind, conditions: &mut [_]| {
                        let id = key(index, kind);
                        engine.add_filter(id, layer, 0, true, conditions)?;
                        keys.push(id);
                        Ok::<_, anyhow::Error>(())
                    };
                    if stage == Stage::Forward {
                        continue;
                    }
                    if let Some(SocketAddr::V4(address)) = endpoint.filter(|_| !v6) {
                        let mut conditions = vec![address_v4(*address.ip())];
                        if stage != Stage::Packet {
                            conditions.push(protocol(TCP));
                            conditions.push(port(FWPM_CONDITION_IP_REMOTE_PORT, address.port()));
                        }
                        if matches!(stage, Stage::Connect | Stage::Receive) {
                            conditions.push(blob(
                                FWPM_CONDITION_ALE_APP_ID,
                                FWP_BYTE_BLOB_TYPE,
                                app.0,
                            ));
                            conditions.push(blob(
                                FWPM_CONDITION_ALE_USER_ID,
                                FWP_SECURITY_DESCRIPTOR_TYPE,
                                &mut system.blob,
                            ));
                        }
                        permit(ENTRY, &mut conditions)?;
                    }
                    if let Some(mut tunnel) = tunnel {
                        let interface = match stage {
                            Stage::Connect => FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
                            Stage::Receive => FWPM_CONDITION_IP_ARRIVAL_INTERFACE,
                            _ => FWPM_CONDITION_IP_LOCAL_INTERFACE,
                        };
                        let interface = condition(
                            interface,
                            FWP_MATCH_EQUAL,
                            FWP_UINT64,
                            FWP_CONDITION_VALUE0_0 {
                                uint64: &mut tunnel,
                            },
                        );
                        if stage == Stage::Packet {
                            permit(TUN_TCP, &mut [interface])?;
                        } else {
                            // Replies are read at the receive layer, where remote port 53
                            // is still the source and therefore continues to match.
                            permit(
                                TUN_UDP_DNS,
                                &mut [
                                    interface,
                                    protocol(UDP),
                                    port(FWPM_CONDITION_IP_REMOTE_PORT, 53),
                                ],
                            )?;
                            if !v6 || ipv6 == Ipv6Mode::Tunnel {
                                permit(TUN_TCP, &mut [interface, protocol(TCP)])?;
                            } else {
                                permit(
                                    TUN_TCP_DNS,
                                    &mut [
                                        interface,
                                        protocol(TCP),
                                        port(FWPM_CONDITION_IP_REMOTE_PORT, 53),
                                    ],
                                )?;
                            }
                        }
                    }
                }
                Ok(())
            })
            .context("installing WFP tunnel permits")?;
        self.permits = Some(engine);
        self.expected_permits = keys;
        self.verify()
    }

    pub fn verify(&self) -> anyhow::Result<()> {
        let kernel = Engine::open(false)?;
        for (index, stage, _, v6) in layers() {
            ensure!(
                kernel.exists(key(index, BLOCK))?,
                "a persistent WFP block is missing or disabled"
            );
            if matches!(stage, Stage::Packet | Stage::Forward) {
                ensure!(
                    kernel.exists(key(index, BOOT))?,
                    "a boot-time WFP block is missing or disabled"
                );
            }
            if stage != Stage::Forward {
                ensure!(
                    kernel.exists(key(index, LOOPBACK))?,
                    "a WFP loopback rule is missing"
                );
                if !v6 {
                    ensure!(
                        kernel.exists(key(index, DHCP))?,
                        "a WFP DHCP rule is missing"
                    );
                }
            }
        }
        if let Some(engine) = &self.permits {
            for id in &self.expected_permits {
                ensure!(engine.exists(*id)?, "a WFP tunnel permit is missing");
            }
        }
        Ok(())
    }

    pub fn disarm(&mut self) -> anyhow::Result<()> {
        self.permits = None;
        self.expected_permits.clear();
        let engine = Engine::open(false)?;
        engine.transaction(|| {
            for (index, _, _, _) in layers() {
                for kind in [BLOCK, BOOT, LOOPBACK, DHCP] {
                    engine.delete_filter(key(index, kind))?;
                }
            }
            // Leave the empty, stable provider and sublayer registered for retries.
            Ok(())
        })
    }
}

fn layers() -> impl Iterator<Item = (usize, Stage, GUID, bool)> {
    LAYERS
        .into_iter()
        .enumerate()
        .flat_map(|(index, (stage, v4, v6))| {
            [
                (index * 2, stage, v4, false),
                (index * 2 + 1, stage, v6, true),
            ]
        })
}

fn key(index: usize, kind: u128) -> GUID {
    GUID::from_u128(FILTER_KEY | ((index as u128) << 4) | kind)
}

fn condition(
    field: GUID,
    match_type: FWP_MATCH_TYPE,
    kind: FWP_DATA_TYPE,
    value: FWP_CONDITION_VALUE0_0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: match_type,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    }
}

fn loopback(match_type: FWP_MATCH_TYPE) -> FWPM_FILTER_CONDITION0 {
    condition(
        FWPM_CONDITION_FLAGS,
        match_type,
        FWP_UINT32,
        FWP_CONDITION_VALUE0_0 {
            uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
        },
    )
}

fn protocol(number: u8) -> FWPM_FILTER_CONDITION0 {
    condition(
        FWPM_CONDITION_IP_PROTOCOL,
        FWP_MATCH_EQUAL,
        FWP_UINT8,
        FWP_CONDITION_VALUE0_0 { uint8: number },
    )
}

fn port(field: GUID, port: u16) -> FWPM_FILTER_CONDITION0 {
    condition(
        field,
        FWP_MATCH_EQUAL,
        FWP_UINT16,
        FWP_CONDITION_VALUE0_0 { uint16: port },
    )
}

fn address_v4(ip: std::net::Ipv4Addr) -> FWPM_FILTER_CONDITION0 {
    condition(
        FWPM_CONDITION_IP_REMOTE_ADDRESS,
        FWP_MATCH_EQUAL,
        FWP_UINT32,
        FWP_CONDITION_VALUE0_0 {
            uint32: u32::from(ip),
        },
    )
}

fn blob(field: GUID, kind: FWP_DATA_TYPE, data: *mut FWP_BYTE_BLOB) -> FWPM_FILTER_CONDITION0 {
    condition(
        field,
        FWP_MATCH_EQUAL,
        kind,
        FWP_CONDITION_VALUE0_0 { byteBlob: data },
    )
}

fn dhcp(stage: Stage) -> Vec<FWPM_FILTER_CONDITION0> {
    if stage == Stage::Packet {
        return vec![address_v4(std::net::Ipv4Addr::BROADCAST)];
    }
    let mut conditions = vec![
        protocol(UDP),
        port(FWPM_CONDITION_IP_LOCAL_PORT, 68),
        port(FWPM_CONDITION_IP_REMOTE_PORT, 67),
    ];
    if stage != Stage::Receive {
        conditions.push(address_v4(std::net::Ipv4Addr::BROADCAST));
    }
    conditions
}

struct Engine(HANDLE);

// SAFETY: WFP sessions are process handles, not tied to a thread. Each handle
// has one owner and the manager serializes all calls and transaction lifetimes.
unsafe impl Send for Engine {}

impl Engine {
    fn open(dynamic: bool) -> anyhow::Result<Self> {
        let mut engine = null_mut();
        let session = FWPM_SESSION0 {
            flags: if dynamic {
                FWPM_SESSION_FLAG_DYNAMIC
            } else {
                0
            },
            txnWaitTimeoutInMSec: 1_000,
            ..Default::default()
        };
        // SAFETY: open a local, authenticated BFE session into a writable handle.
        check("open BFE session", unsafe {
            FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut engine)
        })?;
        Ok(Self(engine))
    }

    fn transaction(&self, apply: impl FnOnce() -> anyhow::Result<()>) -> anyhow::Result<()> {
        // SAFETY: the engine handle is live and our manager is its sole user.
        check("begin WFP transaction", unsafe {
            FwpmTransactionBegin0(self.0, 0)
        })?;
        let result = apply().and_then(|()| {
            // SAFETY: a writable transaction was just opened on this engine.
            check("commit WFP transaction", unsafe {
                FwpmTransactionCommit0(self.0)
            })
        });
        if result.is_err() {
            // SAFETY: abort the transaction opened above; no partial policy is committed.
            unsafe { FwpmTransactionAbort0(self.0) };
        }
        result
    }

    fn ensure_provider(&self) -> anyhow::Result<()> {
        let mut name = wide("PClient traffic guard");
        let mut provider_id = PROVIDER;
        let provider = FWPM_PROVIDER0 {
            providerKey: PROVIDER,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: null_mut(),
            },
            flags: FWPM_PROVIDER_FLAG_PERSISTENT,
            ..Default::default()
        };
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER,
            displayData: provider.displayData,
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: &mut provider_id,
            weight: u16::MAX,
            ..Default::default()
        };
        // SAFETY: the provider/sublayer records and names are valid for the call;
        // the default WFP object DACL is used by the LocalSystem service.
        check_or_exists("add WFP provider", unsafe {
            FwpmProviderAdd0(self.0, &provider, null_mut())
        })?;
        check_or_exists("add WFP sublayer", unsafe {
            FwpmSubLayerAdd0(self.0, &sublayer, null_mut())
        })
    }

    fn install_static(
        &self,
        key: GUID,
        layer: GUID,
        flags: u32,
        permit: bool,
        conditions: &mut [FWPM_FILTER_CONDITION0],
    ) -> anyhow::Result<()> {
        self.delete_filter(key)?;
        self.add_filter(key, layer, flags, permit, conditions)
    }

    fn add_filter(
        &self,
        key: GUID,
        layer: GUID,
        flags: u32,
        permit: bool,
        conditions: &mut [FWPM_FILTER_CONDITION0],
    ) -> anyhow::Result<()> {
        let mut name = wide(if permit {
            "PClient permit"
        } else {
            "PClient block"
        });
        let mut provider = PROVIDER;
        let filter = FWPM_FILTER0 {
            filterKey: key,
            providerKey: &mut provider,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: null_mut(),
            },
            flags: flags
                | if permit {
                    0
                } else {
                    FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
                },
            layerKey: layer,
            subLayerKey: SUBLAYER,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 {
                    uint8: if permit { 15 } else { 0 },
                },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: if conditions.is_empty() {
                null_mut()
            } else {
                conditions.as_mut_ptr()
            },
            action: FWPM_ACTION0 {
                r#type: if permit {
                    FWP_ACTION_PERMIT
                } else {
                    FWP_ACTION_BLOCK
                },
                ..Default::default()
            },
            ..Default::default()
        };
        // SAFETY: all pointers in the filter and its typed conditions are valid
        // until the synchronous API call copies the record.
        check("add WFP filter", unsafe {
            FwpmFilterAdd0(self.0, &filter, null_mut(), null_mut())
        })
        .with_context(|| format!("filter {:08x}, layer {:08x}", key.data1, layer.data1))
    }

    fn delete_filter(&self, key: GUID) -> anyhow::Result<()> {
        // SAFETY: a live session and the key of one PClient filter.
        let result = unsafe { FwpmFilterDeleteByKey0(self.0, &key) };
        if result == FWP_E_FILTER_NOT_FOUND as u32 {
            return Ok(());
        }
        check("delete WFP filter", result)
    }

    fn exists(&self, key: GUID) -> anyhow::Result<bool> {
        let mut data: *mut FWPM_FILTER0 = null_mut();
        // SAFETY: data receives an allocated WFP record on success.
        let result = unsafe { FwpmFilterGetByKey0(self.0, &key, &mut data) };
        if result == FWP_E_FILTER_NOT_FOUND as u32 {
            return Ok(false);
        }
        check("inspect WFP filter", result)?;
        // SAFETY: the successful call returned an initialized filter.
        let enabled = unsafe { (*data).flags & FWPM_FILTER_FLAG_DISABLED == 0 };
        // SAFETY: WFP allocated this object and provides its own allocator.
        unsafe { FwpmFreeMemory0((&mut data as *mut *mut FWPM_FILTER0).cast()) };
        Ok(enabled)
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: this is the live WFP session handle owned by this Engine.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

struct AppId(*mut FWP_BYTE_BLOB);

impl AppId {
    fn current() -> anyhow::Result<Self> {
        let path: Vec<u16> = std::env::current_exe()?
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect();
        let mut blob = null_mut();
        // SAFETY: the executable path is NUL-terminated and the output is writable.
        check("get PClient executable identity", unsafe {
            FwpmGetAppIdFromFileName0(path.as_ptr(), &mut blob)
        })?;
        Ok(Self(blob))
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        // SAFETY: WFP allocated this APP_ID and owns its deallocation routine.
        unsafe { FwpmFreeMemory0((&mut self.0 as *mut *mut FWP_BYTE_BLOB).cast()) };
    }
}

struct SystemUser {
    blob: FWP_BYTE_BLOB,
}

impl SystemUser {
    fn new() -> io::Result<Self> {
        let rule = wide("D:P(A;;0x1;;;SY)");
        let mut descriptor = null_mut();
        let mut size = 0;
        // SAFETY: the SDDL string and writable out-parameters live through the call.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                rule.as_ptr(),
                1,
                &mut descriptor,
                &mut size,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            blob: FWP_BYTE_BLOB {
                size,
                data: descriptor.cast(),
            },
        })
    }
}

impl Drop for SystemUser {
    fn drop(&mut self) {
        // SAFETY: ConvertStringSecurityDescriptorToSecurityDescriptorW allocated this buffer.
        unsafe { LocalFree(self.blob.data.cast()) };
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn check(operation: &str, result: u32) -> anyhow::Result<()> {
    ensure!(result == 0, "{operation}: WFP error 0x{result:08x}");
    Ok(())
}

fn check_or_exists(operation: &str, result: u32) -> anyhow::Result<()> {
    if result == FWP_E_ALREADY_EXISTS as u32 {
        return Ok(());
    }
    check(operation, result)
}
