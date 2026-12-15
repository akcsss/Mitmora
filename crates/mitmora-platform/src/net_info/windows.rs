use std::collections::HashSet;
use std::mem::{MaybeUninit, size_of};
use std::net::Ipv4Addr;
use std::ptr::null;

use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
    GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

use super::usable;

/// Enumerates unicast IPv4 addresses even when a VPN has changed the default route.
#[expect(unsafe_code, reason = "Win32 GetAdaptersAddresses linked buffer")]
pub(super) fn adapter_addresses() -> Option<Vec<Ipv4Addr>> {
    let mut bytes = 15_000u32;
    for _ in 0..3 {
        let len = (bytes as usize).div_ceil(size_of::<IP_ADAPTER_ADDRESSES_LH>());
        let mut buffer = Vec::<MaybeUninit<IP_ADAPTER_ADDRESSES_LH>>::with_capacity(len);
        let head = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let flags = GAA_FLAG_INCLUDE_GATEWAYS
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_DNS_SERVER;
        // SAFETY: the allocation is aligned for the adapter structures and holds at least
        // `bytes` bytes. The API initializes its own linked structures inside it on success.
        let result =
            unsafe { GetAdaptersAddresses(u32::from(AF_INET), flags, null(), head, &mut bytes) };
        if result == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if result != 0 {
            return None;
        }

        let mut results = Vec::new();
        // SAFETY: each adapter and unicast pointer comes from the successful call above.
        // The buffer remains allocated throughout traversal; socket addresses are checked
        // for null, family, and length before reading the IPv4 structure.
        unsafe {
            let mut adapter = head;
            while let Some(info) = adapter.as_ref() {
                adapter = info.Next;
                if info.OperStatus != IfOperStatusUp {
                    continue;
                }
                let lan = matches!(info.IfType, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211)
                    && info.PhysicalAddressLength != 0;
                let rank = (!lan, info.FirstGatewayAddress.is_null(), info.Ipv4Metric);
                let mut address = info.FirstUnicastAddress;
                while let Some(item) = address.as_ref() {
                    address = item.Next;
                    let socket = item.Address;
                    if socket.lpSockaddr.is_null()
                        || socket.iSockaddrLength < size_of::<SOCKADDR_IN>() as i32
                        || (*socket.lpSockaddr).sa_family != AF_INET
                    {
                        continue;
                    }
                    let ipv4 = &*socket.lpSockaddr.cast::<SOCKADDR_IN>();
                    let ip = Ipv4Addr::from(ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
                    if usable(ip) {
                        results.push((rank, ip));
                    }
                }
            }
        }
        results.sort_unstable();
        let mut seen = HashSet::new();
        return Some(
            results
                .into_iter()
                .filter_map(|(_, ip)| seen.insert(ip).then_some(ip))
                .collect(),
        );
    }
    None
}
