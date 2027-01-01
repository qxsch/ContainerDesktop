//! The Mac's own IPv4 addresses, which a hybrid broker refuses as destinations, as the Windows broker refuses
//! the host's interface addresses. A proxy may use a different route from the broker, so every interface counts.

use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    ptr::null_mut,
};

use anyhow::{Context, Result, ensure};

/// The IPv4 address in an address that `getifaddrs` returned: none for a null address and for any other family.
///
/// # Safety
///
/// `address` is null or points to an address that `freeifaddrs` has not freed.
unsafe fn ipv4(address: *const libc::sockaddr) -> Option<Ipv4Addr> {
    let generic = unsafe { address.as_ref() }?;
    if i32::from(generic.sa_family) != libc::AF_INET {
        return None;
    }
    let inet = unsafe { address.cast::<libc::sockaddr_in>().as_ref() }?;
    Some(Ipv4Addr::from(u32::from_be(inet.sin_addr.s_addr)))
}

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
    // getifaddrs returns a linked list that stays valid until freeifaddrs.
    while let Some(ifa) = unsafe { entry.as_ref() } {
        if let Some(local) = unsafe { ipv4(ifa.ifa_addr) } {
            ensure!(
                !addresses.iter().any(|a| a.ip() == local),
                "host destination denied"
            );
        }
        entry = ifa.ifa_next;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_ipv4_address_yields_an_address() {
        assert_eq!(unsafe { ipv4(std::ptr::null()) }, None);

        let mut other: libc::sockaddr = unsafe { std::mem::zeroed() };
        other.sa_family = libc::AF_INET6 as libc::sa_family_t;
        assert_eq!(unsafe { ipv4(&other) }, None);

        let mut inet: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        inet.sin_family = libc::AF_INET as libc::sa_family_t;
        inet.sin_addr.s_addr = u32::from_ne_bytes([10, 1, 2, 3]);
        let address = (&inet as *const libc::sockaddr_in).cast::<libc::sockaddr>();
        assert_eq!(unsafe { ipv4(address) }, Some(Ipv4Addr::new(10, 1, 2, 3)));
    }

    #[test]
    fn the_loopback_address_of_this_mac_is_refused_and_another_is_not() {
        let error = reject_host_addresses(&[SocketAddr::from(([127, 0, 0, 1], 80))]).unwrap_err();
        assert_eq!(error.to_string(), "host destination denied");
        assert!(reject_host_addresses(&[SocketAddr::from(([203, 0, 113, 7], 80))]).is_ok());
    }
}
