use std::{
   collections::{
      BTreeMap,
      BTreeSet,
   },
   env,
   fs,
   io,
   ops::Deref,
   os::unix::fs::FileTypeExt as _,
   path::{
      Component,
      Path,
      PathBuf,
   },
   str::FromStr,
   time::{
      SystemTime,
      UNIX_EPOCH,
   },
};

use flub::Error;
use misstep::{
   OptionExt as _,
   Result,
   ResultExt as _,
   ensure,
};
use serde::{
   Deserialize,
   Serialize,
};

use crate::relay::{
   Mode,
   SOCKET_PORT_BASE,
   Target,
};

/// The external-builders protocol revision this program speaks.
#[derive(Deserialize)]
#[serde(try_from = "u64")]
struct Version;

impl TryFrom<u64> for Version {
   type Error = UnsupportedVersion;

   fn try_from(version: u64) -> Result<Self, UnsupportedVersion> {
      if version == 1 {
         Ok(Self)
      } else {
         Err(UnsupportedVersion(version))
      }
   }
}

#[derive(Debug, Error)]
#[error("unsupported build.json version {0}")]
struct UnsupportedVersion(u64);

/// What the guest runs on, from the derivation's `system`.
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum System {
   #[serde(rename = "aarch64-linux")]
   Aarch64,
   #[serde(rename = "x86_64-linux")]
   X86_64,
}

/// The parts of Nix's build.json the host acts on. The guest reads the
/// same file for the rest.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Build {
   #[serde(rename = "version")]
   _version:           Version,
   pub env:            BTreeMap<String, String>,
   pub top_tmp_dir:    PathBuf,
   tmp_dir:            PathBuf,
   tmp_dir_in_sandbox: PathBuf,
   store_dir:          PathBuf,
   pub real_store_dir: PathBuf,
   pub system:         System,
}

#[derive(Deserialize)]
struct Attrs {
   #[serde(rename = "outputHash")]
   output_hash: Option<String>,
   #[serde(rename = "__impure", default)]
   impure:      Option<bool>,
}

impl Build {
   pub fn load(path: &Path) -> Result<Self> {
      let text = fs::read(path).with_context(|| format!("reading {}", path.display()))?;

      serde_json::from_slice(&text)
         .with_context(|| format!("parsing {}", path.display()))
         .erase()
   }

   /// Whether Nix would run this derivation without a network namespace, a
   /// fixed-output or impure derivation. The guest decides by the same rule.
   pub fn networked(&self) -> Result<bool> {
      let hash = self
         .env
         .get("outputHash")
         .is_some_and(|hash| !hash.is_empty());

      let impure = self.env.get("__impure").is_some_and(|flag| flag == "1");

      if hash || impure {
         return Ok(true);
      }

      let Some(inside) = self.env.get("NIX_ATTRS_JSON_FILE") else {
         return Ok(false);
      };

      let relative = Path::new(inside)
         .strip_prefix(&self.tmp_dir_in_sandbox)
         .with_context(|| format!("NIX_ATTRS_JSON_FILE {inside} is outside the build directory"))?;

      let file = self.tmp_dir.join(relative);
      let text = fs::read(&file).with_context(|| format!("reading {}", file.display()))?;

      let attrs = serde_json::from_slice::<Attrs>(&text)
         .with_context(|| format!("parsing {}", file.display()))?;

      Ok(attrs.output_hash.is_some_and(|hash| !hash.is_empty()) || attrs.impure.unwrap_or(false))
   }

   /// `NIX_BUILD_CORES`, where 0 asks for every core.
   pub fn cores(&self) -> Result<u32> {
      let cores = self
         .env
         .get("NIX_BUILD_CORES")
         .context("build.json has no NIX_BUILD_CORES")?;

      cores
         .parse::<u32>()
         .with_context(|| format!("NIX_BUILD_CORES {cores} is not a count"))
         .erase()
   }

   /// The `builder-rpc-v0` daemon socket Nix puts in `tmpDir` and points
   /// `NIX_REMOTE` at as `unix://<tmpDirInSandbox>/...`.
   pub fn rpc_socket(&self) -> Result<Option<SocketForward>> {
      let Some(remote) = self.env.get("NIX_REMOTE") else {
         return Ok(None);
      };

      let Some(raw) = remote.strip_prefix("unix://") else {
         return Ok(None);
      };

      let path = raw.split_once('?').map_or(raw, |(path, _query)| path);
      let Ok(guest) = path.parse::<AbsolutePath>() else {
         return Ok(None);
      };

      let Ok(relative) = guest.strip_prefix(&self.tmp_dir_in_sandbox) else {
         return Ok(None);
      };

      if relative
         .components()
         .any(|part| matches!(part, Component::ParentDir))
      {
         return Ok(None);
      }

      let host = AbsolutePath::try_from(self.tmp_dir.join(relative))
         .with_context(|| format!("builder RPC socket for NIX_REMOTE={remote}"))?;

      Ok(Some(SocketForward {
         guest,
         target: Target {
            path: host,
            mode: Mode::NixRpc,
         },
      }))
   }

   /// Resolves the guest's sandbox paths, staging every source outside the
   /// store under the build's top directory, the only other host directory
   /// the guest sees.
   pub fn stage(
      &self,
      paths: &[SandboxPath],
      sockets: &[SocketForward],
      network: bool,
      kvm: bool,
   ) -> Result<Sandbox> {
      let mut placed = Vec::new();
      let mut seen = BTreeSet::new();

      for (index, path) in paths.iter().enumerate() {
         if seen.contains(&path.target) {
            continue;
         }

         if let Some(source) = self.resolve(&path.source, path.optional, &index.to_string())? {
            seen.insert(&path.target);
            placed.push(Placed {
               target: path.target.clone(),
               source,
               optional: path.optional,
            });
         }
      }

      let ca_file = if network { self.ca_file()? } else { None };

      if network {
         self.stage_services()?;
      }

      let mut bound = BTreeSet::new();

      for socket in sockets {
         ensure!(
            bound.insert(&socket.guest),
            "socket path {} is given twice",
            socket.guest.display()
         );

         let metadata = fs::metadata(&socket.target.path)
            .with_context(|| format!("reading the socket {}", socket.target.path.display()))?;
         ensure!(
            metadata.file_type().is_socket(),
            "socket path {} is not a socket",
            socket.target.path.display()
         );
      }

      let sockets = sockets
         .iter()
         .zip(SOCKET_PORT_BASE..)
         .map(|(socket, port)| {
            Forwarded {
               path: socket.guest.clone(),
               port,
            }
         })
         .collect();

      Ok(Sandbox {
         file: self.top_tmp_dir.join("sandbox.json"),
         paths: placed,
         sockets,
         kvm,
         ca_file,
      })
   }

   /// A store source as is, or a staged copy of a regular file elsewhere.
   /// [`None`] for a missing optional source.
   fn resolve(&self, source: &Path, optional: bool, name: &str) -> Result<Option<PathBuf>> {
      let real = source
         .strip_prefix(&self.store_dir)
         .ok()
         .filter(|relative| {
            !relative
               .components()
               .any(|part| matches!(part, Component::ParentDir))
         })
         .map(|relative| self.real_store_dir.join(relative));

      let found = real
         .as_ref()
         .map_or_else(|| fs::metadata(source), fs::symlink_metadata)
         .map(Some)
         .with_context(|| format!("sandbox path {}", source.display()))
         .recover_if::<io::Error, _>(|error| {
            (optional && error.kind() == io::ErrorKind::NotFound).then_some(None)
         })?;

      let Some(found) = found else {
         return Ok(None);
      };

      if real.is_some() {
         return Ok(Some(source.to_path_buf()));
      }

      if optional && !found.is_file() {
         return Ok(None);
      }

      ensure!(
         found.is_file(),
         "sandbox path {} is outside the store and not a regular file",
         source.display()
      );

      let staging = self.top_tmp_dir.join("sandbox-paths");
      fs::create_dir_all(&staging).with_context(|| format!("creating {}", staging.display()))?;
      let staged = staging.join(name);

      fs::copy(source, &staged)
         .with_context(|| format!("staging {} for the guest", source.display()))?;

      Ok(Some(staged))
   }

   /// Nix binds the daemon host's /etc/services into a fixed-output chroot,
   /// and the guest takes it from `<topTmpDir>/services`.
   fn stage_services(&self) -> Result<()> {
      fs::copy("/etc/services", self.top_tmp_dir.join("services"))
         .map(|_bytes| ())
         .context("staging /etc/services for the guest")
         .recover_if::<io::Error, _>(|error| {
            (error.kind() == io::ErrorKind::NotFound).then_some(())
         })
   }

   /// The CA bundle Nix's `ssl-cert-file` defaults to, the first of these
   /// that exists.
   fn ca_file(&self) -> Result<Option<PathBuf>> {
      let candidates = ["NIX_SSL_CERT_FILE", "SSL_CERT_FILE"]
         .into_iter()
         .filter_map(env::var_os)
         .map(PathBuf::from)
         .chain(
            [
               "/etc/ssl/certs/ca-certificates.crt",
               "/nix/var/nix/profiles/default/etc/ssl/certs/ca-bundle.crt",
               "/etc/ssl/cert.pem",
            ]
            .map(PathBuf::from),
         );

      for candidate in candidates {
         if let Some(found) = self.resolve(&candidate, true, "ca-file")? {
            return Ok(Some(found));
         }
      }

      Ok(None)
   }
}

/// The guest's sandbox.json, written just before the guest boots so the
/// clock it carries is current.
pub struct Sandbox {
   file:    PathBuf,
   paths:   Vec<Placed>,
   sockets: Vec<Forwarded>,
   kvm:     bool,
   ca_file: Option<PathBuf>,
}

impl Sandbox {
   /// Writes the file with the host's wall clock, since the guest has no RTC.
   pub fn write(&self) -> Result<()> {
      let clock_nanos = SystemTime::now()
         .duration_since(UNIX_EPOCH)
         .context("the host clock is before 1970")?
         .as_nanos();

      let text = serde_json::to_vec(&SandboxFile {
         paths:       &self.paths,
         sockets:     &self.sockets,
         kvm:         self.kvm,
         ca_file:     self.ca_file.as_deref(),
         clock_nanos: u64::try_from(clock_nanos)
            .context("the host clock is past 64-bit nanoseconds")?,
      })
      .context("serializing sandbox.json")?;

      fs::write(&self.file, text)
         .with_context(|| format!("writing {}", self.file.display()))
         .erase()
   }
}

/// Every store path a closure file lists, `closureInfo`'s `store-paths`, as an
/// identity sandbox path, since Nix adds the closure of each store source.
pub fn closure_paths(files: &[PathBuf]) -> Result<Vec<SandboxPath>> {
   let mut paths = Vec::new();

   for file in files {
      let text = fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;

      for line in text.lines().filter(|line| !line.is_empty()) {
         let path = line
            .parse::<AbsolutePath>()
            .with_context(|| format!("store path {line} in {}", file.display()))?;

         paths.push(SandboxPath {
            target:   path.clone(),
            source:   path,
            optional: false,
         });
      }
   }

   Ok(paths)
}

/// A path that starts at the root, the only kind the guest can place.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct AbsolutePath(PathBuf);

impl TryFrom<PathBuf> for AbsolutePath {
   type Error = NotAbsolute;

   fn try_from(path: PathBuf) -> Result<Self, NotAbsolute> {
      if !path.is_absolute() {
         return Err(NotAbsolute);
      }

      Ok(Self(path))
   }
}

impl FromStr for AbsolutePath {
   type Err = NotAbsolute;

   fn from_str(raw: &str) -> Result<Self, NotAbsolute> {
      Self::try_from(PathBuf::from(raw))
   }
}

/// One forwarded socket's guest path and the host socket backing it.
pub struct SocketForward {
   pub guest:  AbsolutePath,
   pub target: Target,
}

impl AsRef<Path> for AbsolutePath {
   fn as_ref(&self) -> &Path {
      &self.0
   }
}

impl Deref for AbsolutePath {
   type Target = Path;

   fn deref(&self) -> &Path {
      &self.0
   }
}

#[derive(Debug, Error)]
#[error("the path is not absolute")]
pub struct NotAbsolute;

/// `TARGET=SOURCE` or `PATH`, with a trailing `?` when a missing source is
/// fine, as in Nix's `sandbox-paths`.
#[derive(Clone)]
pub struct SandboxPath {
   target:   AbsolutePath,
   source:   AbsolutePath,
   optional: bool,
}

impl FromStr for SandboxPath {
   type Err = NotAbsolute;

   fn from_str(raw: &str) -> Result<Self, NotAbsolute> {
      let (spec, optional) = raw
         .strip_suffix('?')
         .map_or((raw, false), |bare| (bare, true));

      let (target, source) = spec.split_once('=').unwrap_or((spec, spec));

      Ok(Self {
         target: target.parse()?,
         source: source.parse()?,
         optional,
      })
   }
}

#[derive(Serialize)]
struct Placed {
   target:   AbsolutePath,
   source:   PathBuf,
   optional: bool,
}

/// A host socket the guest binds at `path`, reaching the host on vsock `port`.
#[derive(Serialize)]
struct Forwarded {
   path: AbsolutePath,
   port: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SandboxFile<'sandbox> {
   paths:       &'sandbox [Placed],
   #[serde(skip_serializing_if = "<[_]>::is_empty")]
   sockets:     &'sandbox [Forwarded],
   kvm:         bool,
   #[serde(skip_serializing_if = "Option::is_none")]
   ca_file:     Option<&'sandbox Path>,
   clock_nanos: u64,
}

#[cfg(test)]
mod tests {
   use std::{
      collections::BTreeMap,
      env,
      fs,
      ops::Deref,
      path::{
         Path,
         PathBuf,
      },
      process,
      sync::atomic::{
         AtomicU64,
         Ordering,
      },
   };

   use misstep::{
      Result,
      bail,
   };

   use crate::{
      relay::Mode,
      request::{
         AbsolutePath,
         Build,
         SandboxPath,
         System,
         Version,
      },
   };

   static NEXT_TEST_DIR: AtomicU64 = AtomicU64::new(0);

   struct TestDir(PathBuf);

   impl TestDir {
      fn new(name: &str) -> Self {
         let sequence = NEXT_TEST_DIR.fetch_add(1, Ordering::Relaxed);
         Self(env::temp_dir().join(format!("boma-request-{name}-{}-{sequence}", process::id())))
      }
   }

   impl Deref for TestDir {
      type Target = Path;

      fn deref(&self) -> &Path {
         &self.0
      }
   }

   impl Drop for TestDir {
      fn drop(&mut self) {
         let _gone = fs::remove_dir_all(&self.0);
      }
   }

   fn test_build(root: &Path) -> Build {
      Build {
         _version:           Version,
         env:                BTreeMap::new(),
         top_tmp_dir:        root.join("top"),
         tmp_dir:            root.join("tmp"),
         tmp_dir_in_sandbox: PathBuf::from("/sandbox"),
         store_dir:          root.join("store"),
         real_store_dir:     root.join("real-store"),
         system:             System::X86_64,
      }
   }

   #[test]
   fn parses_sandbox_paths() -> Result<()> {
      let path = "/nix/store/example".parse::<AbsolutePath>()?;
      assert_eq!(&*path, Path::new("/nix/store/example"));
      assert!("relative/path".parse::<AbsolutePath>().is_err());
      assert!("".parse::<AbsolutePath>().is_err());

      let path = "/guest=/host/source?".parse::<SandboxPath>()?;
      assert_eq!(&*path.target, Path::new("/guest"));
      assert_eq!(&*path.source, Path::new("/host/source"));
      assert!(path.optional);

      let identity = "/host/source".parse::<SandboxPath>()?;
      assert_eq!(&*identity.target, Path::new("/host/source"));
      assert_eq!(&*identity.source, Path::new("/host/source"));
      assert!(!identity.optional);
      assert!("/guest=relative".parse::<SandboxPath>().is_err());
      assert!("relative".parse::<SandboxPath>().is_err());
      Ok(())
   }

   #[test]
   fn handles_nullable_attrs_and_optional_staging() -> Result<()> {
      let root = TestDir::new("request");
      let mut build = test_build(&root);
      fs::create_dir_all(&build.tmp_dir)?;
      let attrs = build.tmp_dir.join(".attrs.json");
      build.env.insert(
         String::from("NIX_ATTRS_JSON_FILE"),
         String::from("/sandbox/.attrs.json"),
      );

      fs::write(&attrs, r#"{"__impure":null}"#)?;
      assert!(!build.networked()?);

      fs::write(&attrs, r#"{"__impure":true}"#)?;
      assert!(build.networked()?);

      fs::create_dir_all(root.join("real-store"))?;
      let source = build.store_dir.join("present");
      fs::write(root.join("real-store").join("present"), b"source")?;
      let target = AbsolutePath(PathBuf::from("/target"));
      let paths = [
         SandboxPath {
            target:   target.clone(),
            source:   AbsolutePath(root.join("missing")),
            optional: true,
         },
         SandboxPath {
            target,
            source: AbsolutePath(source.clone()),
            optional: false,
         },
      ];

      let sandbox = build.stage(&paths, &[], false, false)?;
      assert_eq!(sandbox.paths.len(), 1);
      assert_eq!(sandbox.paths[0].source, source);

      build.env.insert(
         String::from("NIX_REMOTE"),
         String::from("unix:///sandbox/.nix-socket"),
      );
      let rpc = build.rpc_socket()?;
      let Some(rpc) = rpc else {
         bail!("expected builder RPC socket");
      };
      assert_eq!(&*rpc.guest, Path::new("/sandbox/.nix-socket"));
      assert_eq!(&*rpc.target.path, build.tmp_dir.join(".nix-socket"));
      assert_eq!(rpc.target.mode, Mode::NixRpc);

      build.env.insert(
         String::from("NIX_REMOTE"),
         String::from("local?root=/sandbox/store"),
      );
      assert!(build.rpc_socket()?.is_none());

      build.env.insert(
         String::from("NIX_REMOTE"),
         String::from("unix:///outside/.nix-socket"),
      );
      assert!(build.rpc_socket()?.is_none());

      Ok(())
   }
}
