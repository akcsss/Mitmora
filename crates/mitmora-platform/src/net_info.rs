//! Local network interface discovery (LAN IPv4 address for mobile/device proxy onboarding).

use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::path::PathBuf;

#[cfg(windows)]
mod windows;

/// Where the system's hosts file is.
pub fn hosts_file() -> PathBuf {
    #[cfg(windows)]
    {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        PathBuf::from(root).join("System32\\drivers\\etc\\hosts")
    }
    #[cfg(not(windows))]
    PathBuf::from("/etc/hosts")
}

/// Discovers local LAN IP addresses reachable by other devices on the same network.
pub trait NetInfo: Send + Sync {
    /// Returns non-loopback local IPv4 addresses (primary route first).
    fn lan_ipv4_addresses(&self) -> Vec<Ipv4Addr>;
}

/// Discovers Windows adapters directly, with a route-based fallback on other platforms.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemNetInfo;

impl NetInfo for SystemNetInfo {
    fn lan_ipv4_addresses(&self) -> Vec<Ipv4Addr> {
        #[cfg(windows)]
        if let Some(addresses) = windows::adapter_addresses() {
            return addresses;
        }
        let mut out = Vec::new();
        for probe in ["192.0.2.1:80", "10.255.255.1:80", "172.16.0.1:80"] {
            if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
                && sock.connect(probe).is_ok()
                && let Ok(local) = sock.local_addr()
                && let IpAddr::V4(ip) = local.ip()
                && usable(ip)
                && !out.contains(&ip)
            {
                out.push(ip);
            }
        }
        #[cfg(target_os = "linux")]
        append_linux_interface_ipv4(&mut out);
        #[cfg(target_os = "macos")]
        append_macos_interface_ipv4(&mut out);
        out
    }
}

#[cfg(target_os = "linux")]
fn append_linux_interface_ipv4(out: &mut Vec<Ipv4Addr>) {
    // Fallback when no default route exists (e.g. isolated LAN or container with eth0):
    // parse `ip -4 -o addr show up scope global` output (`... inet 192.168.1.10/24 ...`).
    let Ok(output) = std::process::Command::new("ip")
        .args(["-4", "-o", "addr", "show", "up", "scope", "global"])
        .output()
    else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let mut tokens = line.split_whitespace();
        while let Some(tok) = tokens.next() {
            if tok == "inet"
                && let Some(cidr) = tokens.next()
                && let Some(ip_str) = cidr.split('/').next()
                && let Ok(ip) = ip_str.parse::<Ipv4Addr>()
                && usable(ip)
                && !out.contains(&ip)
            {
                out.push(ip);
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn append_macos_interface_ipv4(out: &mut Vec<Ipv4Addr>) {
    let Ok(output) = std::process::Command::new("/sbin/ifconfig").output() else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("inet ")
            && let Some(ip_str) = rest.split_whitespace().next()
            && let Ok(ip) = ip_str.parse::<Ipv4Addr>()
            && usable(ip)
            && !out.contains(&ip)
        {
            out.push(ip);
        }
    }
}

fn usable(ip: Ipv4Addr) -> bool {
    !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() && !ip.is_multicast()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_ipv4_never_returns_loopback_or_unspecified() {
        for ip in SystemNetInfo.lan_ipv4_addresses() {
            assert!(!ip.is_loopback());
            assert!(!ip.is_unspecified());
            assert!(!ip.is_link_local());
        }
    }
}
