//! The Mac's own IPv4 addresses, which a hybrid broker refuses as destinations, as the Windows broker refuses
//! the host's interface addresses. A proxy may use a different route from the broker, so every interface counts.

use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    ptr::null_mut,
};

use anyhow::{Context, Result, ensure};

pub(crate) fn reject_host_addresses(addresses: &[SocketAddr]) -> Result<()> {
    struct List(*mut libc::ifaddrs);
    impl Drop for List {
        fn drop(&mut self) {
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let mut head = null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error()).context("cannot confirm the Mac's addresses");
    }
    let list = List(head);
    let mut entry = list.0;
    while !entry.is_null() {
        // getifaddrs returns a linked list that stays valid until freeifaddrs.
        let ifa = unsafe { &*entry };
        if !ifa.ifa_addr.is_null() && i32::from(unsafe { (*ifa.ifa_addr).sa_family }) == libc::AF_INET {
            let address = unsafe { &*ifa.ifa_addr.cast::<libc::sockaddr_in>() };
            let local = Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr));
            ensure!(
                !addresses.iter().any(|a| a.ip() == local),
                "host destination denied"
            );
        }
        entry = ifa.ifa_next;
    }
    Ok(())
}
