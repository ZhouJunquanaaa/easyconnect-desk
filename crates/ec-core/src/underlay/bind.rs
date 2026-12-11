use crate::error::{Result, EcError};
use socket2::Socket;

/// Bind a socket directly to a specific network interface so packets egress
/// via the physical NIC and bypass virtual TUN interfaces (such as Clash Verge TUN).
pub fn bind_socket_to_interface(socket: &Socket, interface_name: &str, is_ipv6: bool) -> Result<()> {
    if interface_name.is_empty() {
        return Ok(());
    }
    bind_platform(socket, interface_name, is_ipv6)
}

#[cfg(target_os = "macos")]
fn bind_platform(socket: &Socket, interface_name: &str, is_ipv6: bool) -> Result<()> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;

    let cname = CString::new(interface_name)
        .map_err(|_| EcError::Underlay(format!("invalid interface name: {interface_name}")))?;
    let if_index = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if if_index == 0 {
        return Err(EcError::Underlay(format!(
            "interface '{interface_name}' not found (if_nametoindex=0)"
        )));
    }

    let fd = socket.as_raw_fd();
    let idx: libc::c_uint = if_index;
    let (level, optname) = if is_ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
    } else {
        (libc::IPPROTO_IP, libc::IP_BOUND_IF)
    };

    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            (&idx as *const libc::c_uint).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        let err = std::io::Error::last_os_error();
        return Err(EcError::Underlay(format!(
            "setsockopt(IP_BOUND_IF, {interface_name}#{if_index}) failed: {err}"
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn bind_platform(socket: &Socket, interface_name: &str, _is_ipv6: bool) -> Result<()> {
    socket
        .bind_device(Some(interface_name.as_bytes()))
        .map_err(|e| {
            EcError::Underlay(format!(
                "SO_BINDTODEVICE({interface_name}) failed (may require CAP_NET_RAW): {e}"
            ))
        })
}

#[cfg(target_os = "windows")]
fn bind_platform(socket: &Socket, interface_name: &str, is_ipv6: bool) -> Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{setsockopt, IPPROTO_IP, IPPROTO_IPV6};

    // Resolve interface index by name via if_nametoindex in iphlpapi
    let cstr = std::ffi::CString::new(interface_name)
        .map_err(|_| EcError::Underlay(format!("invalid interface name: {interface_name}")))?;
    let if_index = unsafe {
        windows_sys::Win32::NetworkManagement::IpHelper::if_nametoindex(cstr.as_ptr() as *const u8)
    };
    if if_index == 0 {
        return Err(EcError::Underlay(format!(
            "Windows interface '{interface_name}' not found"
        )));
    }

    const IP_UNICAST_IF: i32 = 31;
    const IPV6_UNICAST_IF: i32 = 31;

    let raw_socket = socket.as_raw_socket() as usize;
    let val: u32 = if is_ipv6 {
        if_index
    } else {
        // Windows IP_UNICAST_IF expects the interface index in network byte order (big-endian)
        if_index.to_be()
    };
    let (level, opt) = if is_ipv6 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF)
    } else {
        (IPPROTO_IP, IP_UNICAST_IF)
    };

    let ret = unsafe {
        setsockopt(
            raw_socket,
            level,
            opt,
            (&val as *const u32).cast::<u8>(),
            std::mem::size_of::<u32>() as i32,
        )
    };
    if ret != 0 {
        let err = std::io::Error::last_os_error();
        return Err(EcError::Underlay(format!(
            "setsockopt(IP_UNICAST_IF, {interface_name}#{if_index}) failed: {err}"
        )));
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn bind_platform(_socket: &Socket, _interface_name: &str, _is_ipv6: bool) -> Result<()> {
    Ok(())
}
