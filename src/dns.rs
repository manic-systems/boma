//! DNS for networked guests, spliced over TCP and vsock to the host's resolver,
//! since the NAT's 192.168.64.1 answers nothing behind a local resolver.

use std::{
   ffi::CString,
   fs,
   io,
   net::{
      IpAddr,
      Shutdown,
      SocketAddr,
      SocketAddrV6,
      TcpStream,
   },
   os::unix::net::UnixStream,
   thread,
   time::Duration,
};

use crate::relay::splice;

/// The vsock port a networked guest's resolver forwards to.
pub const DNS_PORT: u32 = 53;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// The `nameserver` lines of /etc/resolv.conf, which macOS keeps in step
/// with its primary resolvers.
fn upstreams() -> Vec<SocketAddr> {
   let Ok(text) = fs::read_to_string("/etc/resolv.conf") else {
      return Vec::new();
   };

   parse_upstreams(&text)
}

fn parse_upstreams(text: &str) -> Vec<SocketAddr> {
   text
      .lines()
      .filter_map(|line| {
         let line = line.split(['#', ';']).next()?;
         let mut fields = line.split_whitespace();

         if fields.next()? != "nameserver" {
            return None;
         }

         parse_upstream(fields.next()?)
      })
      .collect()
}

fn parse_upstream(address: &str) -> Option<SocketAddr> {
   let (address, scope) = match address.split_once('%') {
      Some((address, scope)) => (address, Some(scope)),
      None => (address, None),
   };

   match address.parse::<IpAddr>().ok()? {
      IpAddr::V4(address) => scope.is_none().then_some(SocketAddr::from((address, 53))),
      IpAddr::V6(address) => {
         let scope_id = match scope {
            Some(scope) => parse_scope(scope)?,
            None => 0,
         };

         Some(SocketAddr::V6(SocketAddrV6::new(address, 53, 0, scope_id)))
      },
   }
}

#[expect(unsafe_code, reason = "interface scopes require libc")]
fn parse_scope(scope: &str) -> Option<u32> {
   if let Ok(scope_id) = scope.parse::<u32>() {
      return (scope_id != 0).then_some(scope_id);
   }

   let name = CString::new(scope).ok()?;

   // SAFETY: `name` is a live CString and if_nametoindex only reads it.
   let scope_id = unsafe { libc::if_nametoindex(name.as_ptr()) };

   (scope_id != 0).then_some(scope_id)
}

fn connect() -> Option<TcpStream> {
   upstreams()
      .iter()
      .find_map(|address| TcpStream::connect_timeout(address, CONNECT_TIMEOUT).ok())
}

/// Splices one guest connection to the first upstream that answers, closing
/// it when none does. Errors only end the connection, the guest retries.
pub fn relay(guest: UnixStream) -> bool {
   thread::Builder::new()
      .spawn(move || -> io::Result<()> {
         let Some(upstream) = connect() else {
            return guest.shutdown(Shutdown::Both);
         };

         let _nodelay = upstream.set_nodelay(true);
         let _upstream_read = upstream.set_read_timeout(Some(IDLE_TIMEOUT));
         let _upstream_write = upstream.set_write_timeout(Some(IDLE_TIMEOUT));
         let _guest_read = guest.set_read_timeout(Some(IDLE_TIMEOUT));
         let _guest_write = guest.set_write_timeout(Some(IDLE_TIMEOUT));

         splice(guest, upstream.try_clone()?, upstream, TcpStream::shutdown)
      })
      .is_ok()
}

#[cfg(test)]
mod tests {
   use std::net::{
      Ipv6Addr,
      SocketAddr,
      SocketAddrV6,
   };

   use super::parse_upstreams;

   #[test]
   fn parses_upstreams() {
      let ipv4 = SocketAddr::from(([192, 0, 2, 1], 53));
      let secondary = SocketAddr::from(([192, 0, 2, 3], 53));
      let ipv6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 53, 0, 0));
      let scoped = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 53, 0, 42));

      assert_eq!(
         parse_upstreams("nameserver 192.0.2.1\nnameserver ::1\n"),
         vec![ipv4, ipv6]
      );
      assert_eq!(parse_upstreams("nameserver ::1%42\n"), vec![scoped]);
      assert_eq!(
         parse_upstreams("nameserver ::1%boma-no-such-interface\n"),
         Vec::<SocketAddr>::new()
      );

      let text = "  nameserver\t192.0.2.1  # primary\n; nameserver 192.0.2.2\nnameserver \
                  192.0.2.3 ; secondary\nnot-nameserver 192.0.2.4\n";
      assert_eq!(parse_upstreams(text), vec![ipv4, secondary]);
   }
}
