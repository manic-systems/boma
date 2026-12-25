//! One Linux guest per build on Virtualization.framework, booted straight
//! into the initrd's `/init`, which reports the builder's status back over
//! vsock before it powers the machine off.

#![expect(
   unsafe_code,
   reason = "Virtualization.framework is only reachable through objc2's unsafe bindings"
)]

use std::{
   collections::BTreeSet,
   fmt::{
      self,
      Display,
      Formatter,
   },
   fs::File,
   io::{
      self,
      Read as _,
   },
   num::ParseIntError,
   os::{
      fd::FromRawFd as _,
      unix::net::UnixStream,
   },
   path::{
      Path,
      PathBuf,
   },
   str::FromStr,
   sync::{
      atomic::{
         AtomicBool,
         AtomicU64,
         Ordering,
      },
      mpsc::{
         self,
         Receiver,
         RecvTimeoutError,
         Sender,
      },
   },
   thread,
   time::{
      Duration,
      Instant,
   },
};

use block2::RcBlock;
use dispatch2::DispatchQueue;
use flub::Error;
use misstep::{
   OptionExt as _,
   Report,
   Result,
   ResultExt as _,
   bail,
   report,
};
use objc2::{
   AnyThread as _,
   DefinedClass as _,
   define_class,
   msg_send,
   rc::Retained,
   runtime::{
      Bool,
      ProtocolObject,
   },
};
use objc2_foundation::{
   NSArray,
   NSError,
   NSFileHandle,
   NSObject,
   NSObjectProtocol,
   NSProcessInfo,
   NSString,
   NSURL,
};
use objc2_virtualization::{
   VZDirectorySharingDeviceConfiguration,
   VZDiskImageCachingMode,
   VZDiskImageStorageDeviceAttachment,
   VZDiskImageSynchronizationMode,
   VZEntropyDeviceConfiguration,
   VZFileHandleSerialPortAttachment,
   VZGenericPlatformConfiguration,
   VZLinuxBootLoader,
   VZLinuxRosettaAvailability,
   VZLinuxRosettaDirectoryShare,
   VZMACAddress,
   VZNATNetworkDeviceAttachment,
   VZNetworkDeviceConfiguration,
   VZSerialPortConfiguration,
   VZSharedDirectory,
   VZSingleDirectoryShare,
   VZSocketDeviceConfiguration,
   VZStorageDeviceConfiguration,
   VZVirtioBlockDeviceConfiguration,
   VZVirtioConsoleDeviceSerialPortConfiguration,
   VZVirtioEntropyDeviceConfiguration,
   VZVirtioFileSystemDeviceConfiguration,
   VZVirtioNetworkDeviceConfiguration,
   VZVirtioSocketConnection,
   VZVirtioSocketDevice,
   VZVirtioSocketDeviceConfiguration,
   VZVirtioSocketListener,
   VZVirtioSocketListenerDelegate,
   VZVirtualMachine,
   VZVirtualMachineConfiguration,
   VZVirtualMachineDelegate,
};

use crate::{
   dns::{
      DNS_PORT,
      relay,
   },
   relay::{
      SOCKET_PORT_BASE,
      Target,
      forward,
   },
   request::System,
   signals::Signal,
};

/// The vsock port the guest's `/init` reports its boot and the builder's
/// status on.
const STATUS_PORT: u32 = 1;

/// Whether the guest has said `boot`, after which Nix no longer reads the
/// sandbox setup protocol.
pub static BOOTED: AtomicBool = AtomicBool::new(false);

/// How long a status already being sent may trail the guest's power off.
const STATUS_GRACE: Duration = Duration::from_secs(2);
const STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// How the guest's builder ended.
#[derive(Clone, Copy)]
pub enum Outcome {
   Exit(u8),
   Signal(Signal),
}

/// One line the guest's `/init` sends, `boot` as it starts and then the
/// builder's status.
pub enum Message {
   Boot,
   Finished(Outcome),
}

#[derive(Debug, Error)]
pub enum MessageError {
   #[error("guest sent a malformed status {line:?}")]
   Malformed {
      line:  String,
      #[source]
      cause: ParseIntError,
   },
   #[error("guest sent a malformed status {0:?}")]
   Unknown(String),
}

impl FromStr for Message {
   type Err = MessageError;

   fn from_str(line: &str) -> Result<Self, Self::Err> {
      let line = line.trim_end();

      if line == "boot" {
         return Ok(Self::Boot);
      }

      let Some((kind, number)) = line.split_once(' ') else {
         return Err(MessageError::Unknown(line.to_owned()));
      };

      let outcome = match kind {
         "exit" => {
            number.parse().map(Outcome::Exit).map_err(|cause| {
               MessageError::Malformed {
                  line: line.to_owned(),
                  cause,
               }
            })?
         },
         "signal" => {
            number.parse().map(Outcome::Signal).map_err(|cause| {
               MessageError::Malformed {
                  line: line.to_owned(),
                  cause,
               }
            })?
         },
         _ => return Err(MessageError::Unknown(line.to_owned())),
      };

      Ok(Self::Finished(outcome))
   }
}

/// A failed run, split at the guest's `boot` since before it Nix is still
/// reading the sandbox setup protocol.
pub enum Failure {
   Setup(Report),
   Build(Report),
}

/// An [`NSError`]'s localized description, carried as an error so a report
/// keeps it apart from the context it failed in.
#[derive(Debug, Error)]
#[error("{description} ({domain} {code})")]
pub struct FrameworkError {
   description: String,
   domain:      String,
   code:        isize,
}

impl From<&NSError> for FrameworkError {
   fn from(error: &NSError) -> Self {
      Self {
         description: error.localizedDescription().to_string(),
         domain:      error.domain().to_string(),
         code:        error.code(),
      }
   }
}

impl From<Retained<NSError>> for FrameworkError {
   fn from(error: Retained<NSError>) -> Self {
      Self::from(&*error)
   }
}

/// What the main thread waits on.
pub enum Event {
   Started(Option<FrameworkError>),
   Connected(u64),
   Message(u64, Result<Message>),
   Stopped(Option<FrameworkError>),
   Interrupted(i32),
   ParentExited,
}

/// A guest network device's hardware address.
#[derive(Clone, Copy)]
pub struct MacAddress([u8; 6]);

impl From<[u8; 6]> for MacAddress {
   fn from(octets: [u8; 6]) -> Self {
      Self(octets)
   }
}

impl Display for MacAddress {
   fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
      for (index, octet) in self.0.iter().enumerate() {
         if index > 0 {
            formatter.write_str(":")?;
         }

         write!(formatter, "{octet:02x}")?;
      }

      Ok(())
   }
}

/// A finished guest description, every value resolved on the host.
pub struct Plan {
   pub kernel:  PathBuf,
   pub initrd:  PathBuf,
   pub cmdline: String,
   pub cpus:    u32,
   pub memory:  u64,
   pub store:   PathBuf,
   pub top:     PathBuf,
   pub system:  System,
   pub network: Option<MacAddress>,
   pub nested:  bool,
   pub boot:    Duration,
   pub scratch: Option<PathBuf>,
   pub sockets: Vec<Target>,
}

/// A value touched only on the machine's queue.
struct Confined<T>(T);

#[expect(
   clippy::non_send_fields_in_send_ty,
   reason = "sending the framework's objects to their own queue is the point"
)]
/// SAFETY: Virtualization.framework objects may be used from any thread as long
/// as calls are serialized on the machine's queue, and every [`Confined`] is
/// unwrapped only inside `exec_sync` on that queue.
unsafe impl<T> Send for Confined<T> {}

impl<T> Confined<T> {
   fn into_inner(self) -> T {
      self.0
   }
}

struct Ivars {
   events:   Sender<Event>,
   next_seq: AtomicU64,
   /// Each forwarded socket's host target, listening on its index past
   /// [`SOCKET_PORT_BASE`].
   sockets:  Vec<Target>,
}

define_class!(
   /// SAFETY: [`NSObject`] has no subclassing requirements and [`Observer`]
   /// does not implement [`Drop`].
   #[unsafe(super(NSObject))]
   #[ivars = Ivars]
   struct Observer;

   unsafe impl NSObjectProtocol for Observer {}

   unsafe impl VZVirtualMachineDelegate for Observer {
      #[unsafe(method(guestDidStopVirtualMachine:))]
      fn guest_did_stop(&self, _machine: &VZVirtualMachine) {
         self.send(Event::Stopped(None));
      }

      #[unsafe(method(virtualMachine:didStopWithError:))]
      fn did_stop_with_error(&self, _machine: &VZVirtualMachine, error: &NSError) {
         self.send(Event::Stopped(Some(error.into())));
      }
   }

   unsafe impl VZVirtioSocketListenerDelegate for Observer {
      #[unsafe(method(listener:shouldAcceptNewConnection:fromSocketDevice:))]
      fn should_accept(
         &self,
         _listener: &VZVirtioSocketListener,
         connection: &VZVirtioSocketConnection,
         _device: &VZVirtioSocketDevice,
      ) -> Bool {
         // SAFETY: the connection owns a valid descriptor while it is alive,
         // and dup gives the reader its own.
         let (fd, port) = unsafe {
            (
               libc::dup(connection.fileDescriptor()),
               connection.destinationPort(),
            )
         };

         if port == DNS_PORT {
            if fd < 0 {
               return Bool::NO;
            }

            // SAFETY: fd is a fresh socket descriptor nothing else owns.
            let spawned = relay(unsafe { UnixStream::from_raw_fd(fd) });
            return if spawned { Bool::YES } else { Bool::NO };
         }

         let forwarded = port
            .checked_sub(SOCKET_PORT_BASE)
            .and_then(|index| self.ivars().sockets.get(usize::try_from(index).ok()?));

         if let Some(target) = forwarded {
            if fd < 0 {
               return Bool::NO;
            }

            // SAFETY: fd is a fresh socket descriptor nothing else owns.
            let spawned = forward(unsafe { UnixStream::from_raw_fd(fd) }, target.clone());
            return if spawned { Bool::YES } else { Bool::NO };
         }

         let seq = self.ivars().next_seq.fetch_add(1, Ordering::Relaxed);

         if fd < 0 {
            let error = Report::new(io::Error::last_os_error());

            self.send(Event::Message(
               seq,
               Err(error.context("taking the status connection")),
            ));

            return Bool::NO;
         }

         // SAFETY: fd is a fresh descriptor nothing else owns.
         let mut stream = unsafe { File::from_raw_fd(fd) };
         let events = self.ivars().events.clone();
         let (start_tx, start_rx) = mpsc::channel();

         match thread::Builder::new().spawn(move || {
            if start_rx.recv().is_err() {
               return;
            }

            let mut line = String::new();

            let status = stream
               .by_ref()
               .take(64)
               .read_to_string(&mut line)
               .context("reading the guest status")
               .erase()
               .and_then(|_| line.parse().map_err(Report::new));

            let _gone = events.send(Event::Message(seq, status));
         }) {
            Ok(_reader) => {
               self.send(Event::Connected(seq));
               let _started = start_tx.send(());
               Bool::YES
            },
            Err(error) => {
               let error = Report::new(error).context("starting the status reader");
               let _gone = self.ivars().events.send(Event::Message(seq, Err(error)));
               Bool::NO
            },
         }
      }
   }
);

impl Observer {
   fn new(events: Sender<Event>, sockets: Vec<Target>) -> Retained<Self> {
      let this = Self::alloc().set_ivars(Ivars {
         events,
         next_seq: AtomicU64::new(0),
         sockets,
      });
      // SAFETY: NSObject's init on a freshly allocated subclass instance.
      unsafe { msg_send![super(this), init] }
   }

   fn send(&self, event: Event) {
      let _gone = self.ivars().events.send(event);
   }
}

fn file_url(path: &Path) -> Result<Retained<NSURL>> {
   let text = path
      .to_str()
      .with_context(|| format!("{} is not UTF-8", path.display()))?;

   Ok(NSURL::fileURLWithPath(&NSString::from_str(text)))
}

/// Whether this host can give a guest `/dev/kvm`.
pub fn nested_supported() -> bool {
   // SAFETY: a class property with no preconditions.
   unsafe { VZGenericPlatformConfiguration::isNestedVirtualizationSupported() }
}

/// Clamps a CPU count to what both the host and the framework allow.
pub fn clamp_cpus(wanted: u32) -> u32 {
   let host = NSProcessInfo::processInfo().activeProcessorCount();

   // SAFETY: class properties with no preconditions.
   let (low, high) = unsafe {
      (
         VZVirtualMachineConfiguration::minimumAllowedCPUCount(),
         VZVirtualMachineConfiguration::maximumAllowedCPUCount(),
      )
   };

   let wanted = if wanted == 0 {
      host
   } else {
      usize::try_from(wanted).unwrap_or(usize::MAX)
   };

   u32::try_from(wanted.min(host).min(high).max(low)).unwrap_or(u32::MAX)
}

/// Clamps a memory size in bytes to what both the host and the framework allow.
pub fn clamp_memory(wanted: u64) -> u64 {
   let physical = NSProcessInfo::processInfo().physicalMemory();

   // SAFETY: class properties with no preconditions.
   let (low, high) = unsafe {
      (
         VZVirtualMachineConfiguration::minimumAllowedMemorySize(),
         VZVirtualMachineConfiguration::maximumAllowedMemorySize(),
      )
   };

   wanted.min(physical).min(high).max(low)
}

fn configure(plan: &Plan) -> Result<Retained<VZVirtualMachineConfiguration>> {
   let kernel = file_url(&plan.kernel)?;
   let initrd = file_url(&plan.initrd)?;
   let scratch = plan.scratch.as_deref().map(file_url).transpose()?;

   let shared = [
      ("store", file_url(&plan.store)?),
      ("build", file_url(&plan.top)?),
   ];

   // SAFETY: every call below builds fresh configuration objects that nothing
   // else references, with arguments checked on the Rust side.
   unsafe {
      let boot = VZLinuxBootLoader::initWithKernelURL(VZLinuxBootLoader::alloc(), &kernel);
      boot.setInitialRamdiskURL(Some(&initrd));
      boot.setCommandLine(&NSString::from_str(&plan.cmdline));

      let platform = VZGenericPlatformConfiguration::new();

      if plan.nested {
         platform.setNestedVirtualizationEnabled(true);
      }

      let output = NSFileHandle::initWithFileDescriptor(NSFileHandle::alloc(), libc::STDOUT_FILENO);

      let attachment =
         VZFileHandleSerialPortAttachment::initWithFileHandleForReading_fileHandleForWriting(
            VZFileHandleSerialPortAttachment::alloc(),
            None,
            Some(&output),
         );

      let console = VZVirtioConsoleDeviceSerialPortConfiguration::new();
      console.setAttachment(Some(&attachment));

      let mut shares = Vec::<Retained<VZDirectorySharingDeviceConfiguration>>::new();

      for (tag, directory) in shared {
         let shared =
            VZSharedDirectory::initWithURL_readOnly(VZSharedDirectory::alloc(), &directory, false);

         let share =
            VZSingleDirectoryShare::initWithDirectory(VZSingleDirectoryShare::alloc(), &shared);

         let device = VZVirtioFileSystemDeviceConfiguration::initWithTag(
            VZVirtioFileSystemDeviceConfiguration::alloc(),
            &NSString::from_str(tag),
         );

         device.setShare(Some(&share));
         shares.push(Retained::into_super(device));
      }

      if plan.system == System::X86_64 {
         match VZLinuxRosettaDirectoryShare::availability() {
            VZLinuxRosettaAvailability::Installed => {},
            VZLinuxRosettaAvailability::NotInstalled => {
               bail!("Rosetta is not installed, run softwareupdate --install-rosetta")
            },
            _ => bail!("Rosetta is not supported on this host"),
         }

         let rosetta =
            VZLinuxRosettaDirectoryShare::initWithError(VZLinuxRosettaDirectoryShare::alloc())
               .map_err(FrameworkError::from)
               .context("sharing Rosetta")?;

         let device = VZVirtioFileSystemDeviceConfiguration::initWithTag(
            VZVirtioFileSystemDeviceConfiguration::alloc(),
            &NSString::from_str("rosetta"),
         );

         device.setShare(Some(&rosetta));
         shares.push(Retained::into_super(device));
      }

      let mut networks = Vec::<Retained<VZNetworkDeviceConfiguration>>::new();

      if let Some(mac) = plan.network {
         let text = NSString::from_str(&mac.to_string());

         let address = VZMACAddress::initWithString(VZMACAddress::alloc(), &text)
            .with_context(|| format!("{mac} is not a MAC address"))?;

         let device = VZVirtioNetworkDeviceConfiguration::new();
         device.setMACAddress(&address);
         device.setAttachment(Some(&VZNATNetworkDeviceAttachment::new()));
         networks.push(Retained::into_super(device));
      }

      let mut disks = Vec::<Retained<VZStorageDeviceConfiguration>>::new();

      if let Some(ref url) = scratch {
         let attachment =
            VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_cachingMode_synchronizationMode_error(
               VZDiskImageStorageDeviceAttachment::alloc(),
               url,
               false,
               VZDiskImageCachingMode::Cached,
               VZDiskImageSynchronizationMode::None,
            )
            .map_err(FrameworkError::from)
            .context("attaching the scratch disk")?;

         let device = VZVirtioBlockDeviceConfiguration::initWithAttachment(
            VZVirtioBlockDeviceConfiguration::alloc(),
            &attachment,
         );

         disks.push(Retained::into_super(device));
      }

      let config = VZVirtualMachineConfiguration::new();
      config.setBootLoader(Some(&boot));
      config.setPlatform(&platform);
      config.setCPUCount(usize::try_from(plan.cpus)?);
      config.setMemorySize(plan.memory);

      config.setSerialPorts(&NSArray::from_retained_slice(&[
         Retained::into_super(console) as Retained<VZSerialPortConfiguration>,
      ]));

      config.setDirectorySharingDevices(&NSArray::from_retained_slice(&shares));

      config.setEntropyDevices(&NSArray::from_retained_slice(&[Retained::into_super(
         VZVirtioEntropyDeviceConfiguration::new(),
      )
         as Retained<VZEntropyDeviceConfiguration>]));

      config.setSocketDevices(&NSArray::from_retained_slice(&[Retained::into_super(
         VZVirtioSocketDeviceConfiguration::new(),
      )
         as Retained<VZSocketDeviceConfiguration>]));

      config.setNetworkDevices(&NSArray::from_retained_slice(&networks));
      config.setStorageDevices(&NSArray::from_retained_slice(&disks));

      config
         .validateWithError()
         .map_err(FrameworkError::from)
         .context("invalid machine")?;

      Ok(config)
   }
}

/// Validates the guest, so a bad configuration fails before anything boots.
pub fn prepare(plan: Plan) -> Result<Prepared> {
   Ok(Prepared {
      config:  configure(&plan)?,
      boot:    plan.boot,
      dns:     plan.network.is_some(),
      sockets: plan.sockets,
   })
}

pub struct Prepared {
   config:  Retained<VZVirtualMachineConfiguration>,
   boot:    Duration,
   dns:     bool,
   sockets: Vec<Target>,
}

impl Prepared {
   /// Boots the guest and waits for it to power off.
   pub fn run(
      self,
      events: &Sender<Event>,
      received: &Receiver<Event>,
   ) -> Result<Outcome, Failure> {
      match received.try_recv() {
         Ok(Event::Interrupted(signal)) => {
            return Err(Failure::Setup(Report::msg(format!(
               "stopped the machine on signal {signal}"
            ))));
         },
         Ok(Event::ParentExited) => {
            return Err(Failure::Setup(report!(
               "stopped the machine after parent exited"
            )));
         },
         _ => {},
      }

      let queue = DispatchQueue::new("machine", None);
      let observer = Observer::new(events.clone(), self.sockets);

      let listener = Confined(
         // SAFETY: a fresh listener with no preconditions.
         unsafe { VZVirtioSocketListener::new() },
      );

      let mut machine = None;
      let dns = self.dns;
      let setup = Confined((&self.config, &observer, &listener.0, &mut machine, &queue));

      queue.exec_sync(move || {
         let (config, observer, listener, slot, queue) = setup.into_inner();

         // SAFETY: on the machine's own queue, with a validated configuration.
         unsafe {
            let created = VZVirtualMachine::initWithConfiguration_queue(
               VZVirtualMachine::alloc(),
               config,
               queue,
            );

            created.setDelegate(Some(ProtocolObject::from_ref(&**observer)));
            listener.setDelegate(Some(ProtocolObject::from_ref(&**observer)));

            if let Some(device) = created.socketDevices().firstObject()
               && let Ok(device) = device.downcast::<VZVirtioSocketDevice>()
            {
               device.setSocketListener_forPort(listener, STATUS_PORT);
               if dns {
                  device.setSocketListener_forPort(listener, DNS_PORT);
               }
               for port in (SOCKET_PORT_BASE..).take(observer.ivars().sockets.len()) {
                  device.setSocketListener_forPort(listener, port);
               }
            }

            let started = events_block(observer.ivars().events.clone());
            created.startWithCompletionHandler(&started);
            *slot = Some(Confined(created));
         }
      });

      let Some(created) = machine else {
         return Err(Failure::Setup(report!("the machine was not created")));
      };

      let result = wait(&queue, &created.0, received, self.boot);
      queue.exec_sync(move || drop(created.into_inner()));

      result.map_err(|error| {
         if BOOTED.load(Ordering::Relaxed) {
            Failure::Build(error)
         } else {
            Failure::Setup(error)
         }
      })
   }
}

/// Hard-stops the machine, for a guest that will not power off by itself.
fn halt(
   queue: &DispatchQueue,
   machine: &VZVirtualMachine,
   received: &Receiver<Event>,
   started: bool,
) {
   if !started {
      let deadline = Instant::now() + Duration::from_secs(2);

      while let Ok(event) =
         received.recv_timeout(deadline.saturating_duration_since(Instant::now()))
      {
         if matches!(event, Event::Started(_) | Event::Stopped(_)) {
            break;
         }
      }
   }

   let held = Confined(machine);
   let (stopped_tx, stopped_rx) = mpsc::channel();

   queue.exec_sync(move || {
      let machine = held.into_inner();

      // SAFETY: canStop is queried on the machine's queue.
      if unsafe { machine.canStop() } {
         let stopped = RcBlock::new(move |_: *mut NSError| {
            let _gone = stopped_tx.send(());
         });
         // SAFETY: stopping a machine in a stoppable state.
         unsafe { machine.stopWithCompletionHandler(&stopped) };
      }
   });

   let _stopped = stopped_rx.recv_timeout(STOP_TIMEOUT);
}

/// Waits for power off, and treats a second `boot` as a kernel panic since
/// resets reboot the guest.
fn wait(
   queue: &DispatchQueue,
   machine: &VZVirtualMachine,
   received: &Receiver<Event>,
   boot: Duration,
) -> Result<Outcome> {
   let start = Instant::now();
   let mut pending = BTreeSet::new();
   let mut finished_seq = None;
   let mut outcome = None;
   let mut booted = false;
   let mut started = false;

   let stopped = loop {
      let event = if booted {
         received.recv().context("lost the machine's events")?
      } else {
         match received.recv_timeout(boot.saturating_sub(start.elapsed())) {
            Ok(event) => event,
            Err(RecvTimeoutError::Timeout) => {
               halt(queue, machine, received, started);
               bail!("the guest did not reach init within {} s", boot.as_secs());
            },
            Err(RecvTimeoutError::Disconnected) => bail!("lost the machine's events"),
         }
      };

      match event {
         Event::Started(None) => started = true,
         Event::Started(Some(error)) => {
            bail!(Report::new(error).context("starting the machine"))
         },
         Event::Connected(seq) => {
            let _inserted = pending.insert(seq);
         },
         Event::Message(seq, message) => {
            let _removed = pending.remove(&seq);

            match message {
               Ok(Message::Boot) if !booted => {
                  if finished_seq.is_some_and(|finished| seq > finished) {
                     halt(queue, machine, received, started);
                     break None;
                  }

                  booted = true;
                  BOOTED.store(true, Ordering::Relaxed);
               },
               Ok(Message::Boot) => {
                  halt(queue, machine, received, started);

                  if outcome.is_some() {
                     break None;
                  }

                  bail!("the guest rebooted, likely a kernel panic");
               },
               Ok(Message::Finished(finished)) => {
                  BOOTED.store(true, Ordering::Relaxed);
                  finished_seq = Some(finished_seq.map_or(seq, |previous| previous.max(seq)));
                  outcome = Some(Ok(finished));
               },
               Err(error) if !booted && seq == 0 => {
                  halt(queue, machine, received, started);
                  return Err(error);
               },
               Err(error) => outcome = Some(Err(error)),
            }
         },
         Event::Stopped(error) => break error,
         Event::Interrupted(signal) => {
            halt(queue, machine, received, started);
            bail!("stopped the machine on signal {signal}");
         },
         Event::ParentExited => {
            halt(queue, machine, received, started);
            bail!("stopped the machine after parent exited");
         },
      }
   };

   if let Some(error) = stopped {
      bail!(Report::new(error).context("the machine stopped with an error"));
   }

   let deadline = Instant::now() + STATUS_GRACE;

   while !pending.is_empty() && (outcome.is_none() || (!booted && matches!(&outcome, Some(Err(_)))))
   {
      match received.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
         Ok(Event::Message(seq, Ok(Message::Finished(finished)))) => {
            let _removed = pending.remove(&seq);
            BOOTED.store(true, Ordering::Relaxed);
            finished_seq = Some(finished_seq.map_or(seq, |previous| previous.max(seq)));
            outcome = Some(Ok(finished));
         },
         Ok(Event::Message(seq, Err(error))) => {
            let _removed = pending.remove(&seq);
            outcome = Some(Err(error));
         },
         Ok(Event::Message(seq, Ok(Message::Boot))) => {
            let _removed = pending.remove(&seq);

            if !booted {
               if finished_seq.is_some_and(|finished| seq > finished) {
                  break;
               }

               booted = true;
               BOOTED.store(true, Ordering::Relaxed);

               if outcome.is_some() {
                  break;
               }
            } else if outcome.is_some() {
               break;
            } else {
               bail!("the guest rebooted, likely a kernel panic");
            }
         },
         Ok(Event::Connected(seq)) => {
            let _inserted = pending.insert(seq);
         },
         Ok(_) => {},
         Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
      }
   }

   match outcome {
      Some(Ok(outcome)) => Ok(outcome),
      Some(Err(error)) => Err(error),
      None => bail!("the guest powered off without reporting a status"),
   }
}

fn events_block(events: Sender<Event>) -> RcBlock<dyn Fn(*mut NSError)> {
   RcBlock::new(move |error: *mut NSError| {
      // SAFETY: the framework passes nil or a valid NSError for the call.
      let error = unsafe { error.as_ref() }.map(FrameworkError::from);
      let _gone = events.send(Event::Started(error));
   })
}

#[cfg(test)]
mod tests {
   use crate::machine::{
      MacAddress,
      Message,
      Outcome,
   };

   #[test]
   fn parses_guest_status_and_formats_mac() {
      assert!(matches!("boot\n".parse::<Message>(), Ok(Message::Boot)));
      assert!(matches!(
         "exit 7\n".parse::<Message>(),
         Ok(Message::Finished(Outcome::Exit(7)))
      ));
      assert!(matches!(
         "signal 9".parse::<Message>(),
         Ok(Message::Finished(Outcome::Signal(signal))) if signal.exit_status() == 137
      ));
      assert!("exit nope".parse::<Message>().is_err());
      assert!("signal 0".parse::<Message>().is_err());
      assert!("unknown 1".parse::<Message>().is_err());
      assert!("boot extra".parse::<Message>().is_err());

      let address = MacAddress::from([0x02, 0x00, 0xAB, 0xCD, 0xEF, 0x01]);
      assert_eq!(address.to_string(), "02:00:ab:cd:ef:01");
   }
}
