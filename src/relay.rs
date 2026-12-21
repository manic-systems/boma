//! Guest vsock connections spliced to streams on the host.

use std::{
   io::{
      self,
      Read,
      Write,
   },
   net::Shutdown,
   os::unix::net::UnixStream,
   thread,
};

use crate::request::AbsolutePath;

/// The first vsock port a forwarded socket listens on, the rest follow in
/// `--socket` order.
pub const SOCKET_PORT_BASE: u32 = 1024;

const WORKER_MAGIC_1: u64 = 0x6E69_7863;
const WORKER_MAGIC_2: u64 = 0x6478_696F;
const PROTOCOL_FEATURES_VERSION: u64 = 0x0126;
const ADD_BUILD_FILES: &[u8] = b"add-build-files";
const MAX_FEATURES: usize = 64;
const MAX_FEATURE_LEN: usize = 4096;

/// How a forwarded host unix socket is bridged to the guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
   Raw,
   /// Nix's `builder-rpc-v0` daemon socket. The guest builds in its own tmpfs,
   /// so `add-build-files` must be stripped from the feature handshake to keep
   /// the client streaming blobs instead of naming paths the host cannot read.
   NixRpc,
}

/// A host unix socket the guest reaches on its assigned vsock port.
#[derive(Clone)]
pub struct Target {
   pub path: AbsolutePath,
   pub mode: Mode,
}

/// Copies both ways until each side has closed its half.
pub fn splice<Upstream: Read + Write + Send + 'static>(
   mut guest: UnixStream,
   mut upstream_reader: Upstream,
   mut upstream_writer: Upstream,
   close: fn(&Upstream, Shutdown) -> io::Result<()>,
) -> io::Result<()> {
   let mut guest_reader = guest.try_clone()?;

   let forward = thread::Builder::new().spawn(move || {
      let _copied = io::copy(&mut guest_reader, &mut upstream_writer);
      let _closed = close(&upstream_writer, Shutdown::Write);
   })?;

   let _copied = io::copy(&mut upstream_reader, &mut guest);
   let _closed = guest.shutdown(Shutdown::Write);
   let _joined = forward.join();
   Ok(())
}

/// Splices one guest connection to the host's unix socket at `target`, closing
/// it when nothing listens there. Errors only end the connection.
pub fn forward(mut guest: UnixStream, target: Target) -> bool {
   thread::Builder::new()
      .spawn(move || -> io::Result<()> {
         match UnixStream::connect(&target.path) {
            Ok(mut upstream) => {
               if target.mode == Mode::NixRpc {
                  strip_add_build_files(&mut guest, &mut upstream)?;
               }
               splice(guest, upstream.try_clone()?, upstream, UnixStream::shutdown)
            },
            Err(_) => guest.shutdown(Shutdown::Both),
         }
      })
      .is_ok()
}

fn read_word(stream: &mut impl Read) -> io::Result<u64> {
   let mut bytes = [0_u8; 8];
   stream.read_exact(&mut bytes)?;
   Ok(u64::from_le_bytes(bytes))
}

fn write_word(stream: &mut impl Write, word: u64) -> io::Result<()> {
   stream.write_all(&word.to_le_bytes())
}

fn read_features(stream: &mut impl Read) -> io::Result<Vec<Vec<u8>>> {
   let count = usize::try_from(read_word(stream)?)
      .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "feature count overflow"))?;

   if count > MAX_FEATURES {
      return Err(io::Error::new(
         io::ErrorKind::InvalidData,
         "too many Nix daemon features",
      ));
   }

   let mut features = Vec::with_capacity(count);

   for _ in 0..count {
      let length = usize::try_from(read_word(stream)?)
         .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "feature length overflow"))?;

      if length > MAX_FEATURE_LEN {
         return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Nix daemon feature name is too long",
         ));
      }

      let mut bytes = vec![0_u8; length];
      stream.read_exact(&mut bytes)?;
      let padding = length.next_multiple_of(8) - length;
      let mut pad = [0_u8; 8];
      stream.read_exact(&mut pad[..padding])?;
      features.push(bytes);
   }

   Ok(features)
}

fn write_features(stream: &mut impl Write, features: &[Vec<u8>]) -> io::Result<()> {
   let count = u64::try_from(features.len())
      .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "feature count overflow"))?;
   write_word(stream, count)?;

   for feature in features {
      let length = u64::try_from(feature.len())
         .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "feature length overflow"))?;
      write_word(stream, length)?;
      stream.write_all(feature)?;
      let padding = feature.len().next_multiple_of(8) - feature.len();
      stream.write_all(&[0_u8; 8][..padding])?;
   }

   stream.flush()
}

fn filter_features(from: &mut impl Read, to: &mut impl Write) -> io::Result<()> {
   let features: Vec<Vec<u8>> = read_features(from)?
      .into_iter()
      .filter(|feature| feature.as_slice() != ADD_BUILD_FILES)
      .collect();
   write_features(to, &features)
}

fn strip_add_build_files(
   guest: &mut (impl Read + Write),
   upstream: &mut (impl Read + Write),
) -> io::Result<()> {
   let client_magic = read_word(guest)?;
   let client_version = read_word(guest)?;
   write_word(upstream, client_magic)?;
   write_word(upstream, client_version)?;
   upstream.flush()?;

   let server_magic = read_word(upstream)?;
   let server_version = read_word(upstream)?;
   write_word(guest, server_magic)?;
   write_word(guest, server_version)?;
   guest.flush()?;

   if client_magic == WORKER_MAGIC_1
      && server_magic == WORKER_MAGIC_2
      && client_version.min(server_version) >= PROTOCOL_FEATURES_VERSION
   {
      filter_features(guest, upstream)?;
      filter_features(upstream, guest)?;
   }

   Ok(())
}

#[cfg(test)]
mod tests {
   use std::{
      io::{
         self,
         Read as _,
         Write as _,
      },
      os::unix::net::UnixStream,
      thread,
   };

   use super::{
      PROTOCOL_FEATURES_VERSION,
      WORKER_MAGIC_1,
      WORKER_MAGIC_2,
      read_features,
      read_word,
      splice,
      strip_add_build_files,
      write_features,
      write_word,
   };

   #[test]
   fn strips_add_build_files_from_both_sides_of_handshake() -> io::Result<()> {
      let (mut client, mut relay_guest) = UnixStream::pair()?;
      let (mut relay_upstream, mut server) = UnixStream::pair()?;

      let bridge = thread::spawn(move || -> io::Result<()> {
         strip_add_build_files(&mut relay_guest, &mut relay_upstream)?;
         splice(
            relay_guest,
            relay_upstream.try_clone()?,
            relay_upstream,
            UnixStream::shutdown,
         )
      });

      let peer = thread::spawn(move || -> io::Result<Vec<Vec<u8>>> {
         assert_eq!(read_word(&mut server)?, WORKER_MAGIC_1);
         assert_eq!(read_word(&mut server)?, PROTOCOL_FEATURES_VERSION);
         write_word(&mut server, WORKER_MAGIC_2)?;
         write_word(&mut server, PROTOCOL_FEATURES_VERSION)?;
         server.flush()?;
         let seen = read_features(&mut server)?;
         write_features(&mut server, &[
            b"submit-output".to_vec(),
            b"add-build-files".to_vec(),
         ])?;
         let mut tail = [0_u8; 4];
         server.read_exact(&mut tail)?;
         assert_eq!(&tail, b"ping");
         Ok(seen)
      });

      write_word(&mut client, WORKER_MAGIC_1)?;
      write_word(&mut client, PROTOCOL_FEATURES_VERSION)?;
      client.flush()?;
      assert_eq!(read_word(&mut client)?, WORKER_MAGIC_2);
      assert_eq!(read_word(&mut client)?, PROTOCOL_FEATURES_VERSION);
      write_features(&mut client, &[
         b"submit-output".to_vec(),
         b"add-build-files".to_vec(),
         b"disable-set-options".to_vec(),
      ])?;
      let server_features = read_features(&mut client)?;
      assert_eq!(server_features, vec![b"submit-output".to_vec()]);

      client.write_all(b"ping")?;
      drop(client);
      let bridged = bridge
         .join()
         .map_err(|_| io::Error::other("bridge thread panicked"))?;
      bridged?;
      let client_features = peer
         .join()
         .map_err(|_| io::Error::other("server thread panicked"))??;
      assert_eq!(client_features, vec![
         b"submit-output".to_vec(),
         b"disable-set-options".to_vec()
      ]);
      Ok(())
   }
}
