use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    TCP_TABLE_OWNER_PID_CONNECTIONS,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

use super::ConnectionProcess;

pub(super) fn tcp_client_process(
    client: SocketAddr,
    server: SocketAddr,
) -> Option<ConnectionProcess> {
    let (client, server) = (canonical(client), canonical(server));
    let pid = match (client, server) {
        (SocketAddr::V4(_), SocketAddr::V4(_)) => {
            let table = tcp_table(AF_INET)?;
            rows::<MIB_TCPROW_OWNER_PID>(&table)
                .iter()
                .find(|row| {
                    v4(row.dwLocalAddr, row.dwLocalPort) == client
                        && v4(row.dwRemoteAddr, row.dwRemotePort) == server
                })
                .map(|row| row.dwOwningPid)
        }
        (SocketAddr::V6(_), SocketAddr::V6(_)) => {
            let table = tcp_table(AF_INET6)?;
            rows::<MIB_TCP6ROW_OWNER_PID>(&table)
                .iter()
                .find(|row| {
                    v6(row.ucLocalAddr, row.dwLocalPort) == client
                        && v6(row.ucRemoteAddr, row.dwRemotePort) == server
                })
                .map(|row| row.dwOwningPid)
        }
        _ => None,
    }?;
    Some(ConnectionProcess {
        pid,
        path: image_path(pid),
    })
}

/// IPv4-mapped IPv6 addresses compare as the IPv4 address they carry.
fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// Ports sit in the low 16 bits, in network byte order; addresses in network byte order.
fn port(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

fn v4(addr: u32, raw_port: u32) -> SocketAddr {
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::from(addr.to_ne_bytes())),
        port(raw_port),
    )
}

fn v6(addr: [u8; 16], raw_port: u32) -> SocketAddr {
    canonical(SocketAddr::new(
        IpAddr::V6(Ipv6Addr::from(addr)),
        port(raw_port),
    ))
}

/// The connection table of `family` (`MIB_TCP[6]TABLE_OWNER_PID`), as `u32` words so that
/// its rows are aligned.
#[expect(unsafe_code, reason = "Win32 GetExtendedTcpTable buffer")]
fn tcp_table(family: u16) -> Option<Vec<u32>> {
    let mut bytes = 0u32;
    let mut table = Vec::new();
    // The table can grow between the size query and the read; retry a few times.
    for _ in 0..4 {
        table.resize((bytes as usize).div_ceil(4).max(1), 0u32);
        bytes = u32::try_from(table.len() * 4).ok()?;
        // SAFETY: `table` holds `bytes` writable, 4-byte aligned bytes; the API writes at most
        // that many and reports the size it needs otherwise.
        let result = unsafe {
            GetExtendedTcpTable(
                table.as_mut_ptr().cast(),
                &mut bytes,
                0,
                u32::from(family),
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        match result {
            NO_ERROR => return Some(table),
            ERROR_INSUFFICIENT_BUFFER => continue,
            _ => return None,
        }
    }
    None
}

/// The rows of a table read by [`tcp_table`]: a `u32` count, then the rows.
#[expect(unsafe_code, reason = "reinterpreting the Win32 table rows")]
fn rows<Row>(table: &[u32]) -> &[Row] {
    let Some((&count, rest)) = table.split_first() else {
        return &[];
    };
    // Both row types consist of `u32`s and byte arrays with 4-byte alignment, so they start
    // right after the count.
    let fits = rest.len() * 4 / size_of::<Row>();
    let count = (count as usize).min(fits);
    // SAFETY: `rest` is 4-byte aligned, holds at least `count` rows written by the API, and
    // every bit pattern is a valid row (plain integers and byte arrays).
    unsafe { std::slice::from_raw_parts(rest.as_ptr().cast::<Row>(), count) }
}

#[expect(unsafe_code, reason = "Win32 process image query")]
fn image_path(pid: u32) -> Option<String> {
    // SAFETY: plain Win32 calls; the handle is closed before returning and the buffer length
    // is passed alongside it.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let mut buffer = [0u16; 1024];
        let mut len = buffer.len() as u32;
        let ok =
            QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, buffer.as_mut_ptr(), &mut len);
        CloseHandle(process);
        (ok != 0).then(|| String::from_utf16_lossy(&buffer[..len as usize]))
    }
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream};

    use super::*;

    #[test]
    fn finds_this_process_as_the_owner_of_its_own_client_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap();
        let stream = TcpStream::connect(server).unwrap();
        let client = stream.local_addr().unwrap();
        let _accepted = listener.accept().unwrap();

        let owner = tcp_client_process(client, server).expect("the connection is listed");
        assert_eq!(owner.pid, std::process::id());
        let path = owner.path.expect("own image path");
        let exe = std::env::current_exe().unwrap();
        assert!(
            path.eq_ignore_ascii_case(&exe.to_string_lossy()),
            "{path} vs {exe:?}"
        );

        let unrelated = SocketAddr::from(([127, 0, 0, 1], 1));
        assert!(tcp_client_process(unrelated, server).is_none());
    }
}
