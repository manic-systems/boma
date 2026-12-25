//! Host signal masks, parent-death watching, and the signals the Linux guest reports by number.

#![expect(unsafe_code, reason = "libc has no safe signal or kqueue calls")]

use std::{
   io,
   iter,
   mem::MaybeUninit,
   num::{
      NonZeroU8,
      ParseIntError,
   },
   os::fd::{
      AsRawFd as _,
      FromRawFd as _,
      OwnedFd,
   },
   ptr,
   str::FromStr,
};

/// A signal the guest's builder died of, by its Linux number.
#[derive(Clone, Copy)]
pub struct Signal(NonZeroU8);

impl FromStr for Signal {
   type Err = ParseIntError;

   fn from_str(number: &str) -> Result<Self, Self::Err> {
      number.parse::<NonZeroU8>().map(Self)
   }
}

impl Signal {
   /// The Darwin equivalent, for signals that kill by default on both.
   const fn darwin(self) -> Option<libc::c_int> {
      Some(match self.0.get() {
         1 => libc::SIGHUP,
         2 => libc::SIGINT,
         3 => libc::SIGQUIT,
         4 => libc::SIGILL,
         5 => libc::SIGTRAP,
         6 => libc::SIGABRT,
         7 => libc::SIGBUS,
         8 => libc::SIGFPE,
         9 => libc::SIGKILL,
         10 => libc::SIGUSR1,
         11 => libc::SIGSEGV,
         12 => libc::SIGUSR2,
         13 => libc::SIGPIPE,
         14 => libc::SIGALRM,
         15 => libc::SIGTERM,
         24 => libc::SIGXCPU,
         25 => libc::SIGXFSZ,
         26 => libc::SIGVTALRM,
         27 => libc::SIGPROF,
         31 => libc::SIGSYS,
         _ => return None,
      })
   }

   /// The shell's status for a process this signal killed.
   pub const fn exit_status(self) -> u8 {
      128_u8.saturating_add(self.0.get())
   }

   /// Kills this process with the same signal, its default action restored
   /// and the signal unblocked on this thread.
   ///
   /// # Returns
   ///
   /// Returns where Darwin has no equivalent.
   pub fn raise(self) {
      let Some(signal) = self.darwin() else {
         return;
      };
      // SAFETY: restoring a signal's default action has no preconditions.
      unsafe { libc::signal(signal, libc::SIG_DFL) };
      let _unblocked = iter::once(signal).collect::<SignalSet>().unblock();
      // SAFETY: raise delivers to this thread, which no longer blocks it.
      unsafe { libc::raise(signal) };
   }
}

/// A [`sigset_t`](libc::sigset_t), which every libc signal-mask call takes.
pub struct SignalSet(libc::sigset_t);

impl FromIterator<libc::c_int> for SignalSet {
   fn from_iter<I>(signals: I) -> Self
   where
      I: IntoIterator<Item = libc::c_int>,
   {
      let mut set = MaybeUninit::<libc::sigset_t>::uninit();
      // SAFETY: sigemptyset initializes the set before sigaddset reads it.
      unsafe {
         libc::sigemptyset(set.as_mut_ptr());
         for signal in signals {
            libc::sigaddset(set.as_mut_ptr(), signal);
         }
         Self(set.assume_init())
      }
   }
}

impl SignalSet {
   /// Blocks the set on this thread and every thread it spawns afterwards.
   pub fn block(&self) -> io::Result<()> {
      self.mask(libc::SIG_BLOCK)
   }

   pub fn unblock(&self) -> io::Result<()> {
      self.mask(libc::SIG_UNBLOCK)
   }

   fn mask(&self, how: libc::c_int) -> io::Result<()> {
      // SAFETY: the set is initialized, and the old mask is not asked for.
      match unsafe { libc::pthread_sigmask(how, &raw const self.0, ptr::null_mut()) } {
         0 => Ok(()),
         code => Err(io::Error::from_raw_os_error(code)),
      }
   }

   /// Waits for one of the set's signals, which must be blocked on every
   /// thread so none is delivered elsewhere first.
   pub fn wait(&self) -> io::Result<libc::c_int> {
      let mut signal = 0;
      // SAFETY: the set is initialized and signal is a valid out pointer.
      match unsafe { libc::sigwait(&raw const self.0, &raw mut signal) } {
         0 => Ok(signal),
         code => Err(io::Error::from_raw_os_error(code)),
      }
   }
}

/// Watches a process for exit via Darwin's `kqueue` `EVFILT_PROC`.
pub struct ParentWatch {
   kqueue: Option<OwnedFd>,
}

impl ParentWatch {
   /// Registers an exit watch on this process's current parent.
   pub fn parent() -> io::Result<Self> {
      // SAFETY: getppid has no preconditions and cannot fail.
      let parent = unsafe { libc::getppid() };
      if parent <= 1 {
         return Ok(Self { kqueue: None });
      }
      let watch = Self::for_pid(parent)?;
      // SAFETY: getppid has no preconditions and cannot fail.
      if unsafe { libc::getppid() } != parent {
         return Ok(Self { kqueue: None });
      }
      Ok(watch)
   }

   fn for_pid(pid: libc::pid_t) -> io::Result<Self> {
      let Ok(ident) = usize::try_from(pid) else {
         return Ok(Self { kqueue: None });
      };
      // SAFETY: kqueue takes no arguments and returns a new fd or -1.
      let raw = unsafe { libc::kqueue() };
      if raw < 0 {
         return Err(io::Error::last_os_error());
      }
      // SAFETY: raw is a fresh, owned file descriptor from kqueue.
      let kqueue = unsafe { OwnedFd::from_raw_fd(raw) };
      let change = libc::kevent {
         ident,
         filter: libc::EVFILT_PROC,
         flags: libc::EV_ADD | libc::EV_ONESHOT,
         fflags: libc::NOTE_EXIT,
         data: 0,
         udata: ptr::null_mut(),
      };
      // SAFETY: kqueue is open and change points to one valid kevent.
      let registered = unsafe {
         libc::kevent(
            kqueue.as_raw_fd(),
            &raw const change,
            1,
            ptr::null_mut(),
            0,
            ptr::null(),
         )
      };
      if registered < 0 {
         let error = io::Error::last_os_error();
         if error.raw_os_error() == Some(libc::ESRCH) {
            return Ok(Self { kqueue: None });
         }
         return Err(error);
      }
      Ok(Self {
         kqueue: Some(kqueue),
      })
   }

   /// Blocks until the watched process exits.
   pub fn wait(self) -> io::Result<()> {
      let Some(kqueue) = self.kqueue else {
         return Ok(());
      };
      let mut event = MaybeUninit::<libc::kevent>::uninit();
      loop {
         // SAFETY: kqueue is open and event points to one writable kevent slot.
         let ready = unsafe {
            libc::kevent(
               kqueue.as_raw_fd(),
               ptr::null(),
               0,
               event.as_mut_ptr(),
               1,
               ptr::null(),
            )
         };
         if ready > 0 {
            return Ok(());
         }
         let error = io::Error::last_os_error();
         if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
         }
      }
   }
}

#[cfg(test)]
mod tests {
   use std::{
      io,
      num::ParseIntError,
      process::Command,
   };

   use crate::signals::{
      ParentWatch,
      Signal,
   };

   #[test]
   fn parses_signals_and_exit_status() -> Result<(), ParseIntError> {
      let signal = "9".parse::<Signal>()?;
      assert_eq!(signal.0.get(), 9);
      assert_eq!(signal.exit_status(), 137);
      assert!("0".parse::<Signal>().is_err());
      assert!("256".parse::<Signal>().is_err());
      assert!("signal".parse::<Signal>().is_err());

      let max = "255".parse::<Signal>()?;
      assert_eq!(max.exit_status(), u8::MAX);
      Ok(())
   }

   #[test]
   fn parent_watch_detects_sigkill() -> io::Result<()> {
      let mut child = Command::new("/bin/sleep").arg("60").spawn()?;
      let pid = libc::pid_t::try_from(child.id())
         .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
      let watch = ParentWatch::for_pid(pid)?;
      child.kill()?;
      let _status = child.wait()?;
      watch.wait()?;
      Ok(())
   }
}
