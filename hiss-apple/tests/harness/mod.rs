//! The harness of the ML-DSA enclave tests: a parent that runs each phase in a
//! child process under a deadline, and, inside the child, a bracket around
//! each public call that reaches the Secure Enclave.
//!
//! An enclave operation is a synchronous request to a system service and can
//! block. So the child brackets each call: a progress line before it, an
//! Objective-C autorelease pool around it, and a watchdog thread that ends the
//! process (`_exit(3)`) if the call has not returned within the hang limit.
//! The child makes no call once its run budget is spent, and stops after a
//! call slower than its slow-call limit. Its run budget plus its hang limit
//! is under the parent's deadline, at which the parent kills the child.
//! Nothing is retried.
#![allow(dead_code)] // each test crate uses part of it

use std::ffi::OsString;
use std::io::Write as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

// ---- the parent ------------------------------------------------------------

/// How a child ended.
#[derive(Debug)]
pub enum Outcome {
    /// It exited by itself.
    Exited(ExitStatus),
    /// The parent killed it at its deadline and reaped it.
    Killed(ExitStatus),
}

impl Outcome {
    pub fn succeeded(&self) -> bool {
        matches!(self, Outcome::Exited(s) if s.success())
    }

    /// Killed by `SIGKILL`, and reaped.
    pub fn killed(&self) -> bool {
        matches!(self, Outcome::Killed(s) if s.signal() == Some(9))
    }
}

/// A child process, killed and reaped when dropped if it is still running.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

/// Fail if `marker` is set in this process: a parent never runs inside a
/// child.
pub fn refuse_marker_in_parent(marker: &str) {
    assert!(
        std::env::var_os(marker).is_none(),
        "{marker} is set in the parent's environment: unset it; nothing was run"
    );
}

/// Run the test `test` of this test binary as a child, with `marker` set to
/// `<phase>:<this process's pid>` and `env` added. Polls every 50 ms; at
/// `deadline`, kills the child (`SIGKILL`), reaps it and reports `Killed`.
pub fn run_child(
    test: &str,
    marker: &str,
    phase: &str,
    env: &[(&str, OsString)],
    deadline: Duration,
) -> Outcome {
    let exe = std::env::current_exe().expect("the test binary's path");
    let mut cmd = Command::new(exe);
    cmd.args(["--exact", test, "--nocapture", "--test-threads=1"])
        .stdin(Stdio::null())
        .env(marker, format!("{phase}:{}", std::process::id()));
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = KillOnDrop(cmd.spawn().expect("spawn the child"));
    let start = Instant::now();
    loop {
        if let Some(status) = child.0.try_wait().expect("poll the child") {
            return Outcome::Exited(status);
        }
        if start.elapsed() >= deadline {
            let _ = child.0.kill();
            let status = child.0.wait().expect("reap the child");
            return Outcome::Killed(status);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// In a child: the phase named by `marker`, if this process was started by
/// the parent the marker names. `None` if the marker is unset (the child test
/// run directly by cargo, which then does nothing).
pub fn child_phase(marker: &str) -> Option<String> {
    let value = std::env::var(marker).ok()?;
    let (phase, pid) = value
        .split_once(':')
        .unwrap_or_else(|| panic!("{marker} is not `<phase>:<parent pid>`; no call made"));
    let pid: u32 = pid
        .parse()
        .unwrap_or_else(|_| panic!("{marker} names no parent pid; no call made"));
    assert!(
        std::os::unix::process::parent_id() == pid,
        "{marker} names another parent process; no call made"
    );
    Some(phase.to_owned())
}

/// A directory created by this process (mode 0700), removed when dropped.
///
/// A parent killed before its guards run leaves its directory behind, under
/// the system temporary directory with the name prefix `hiss-apple-mldsa-`.
/// Nothing removes a directory it did not create.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn create() -> Self {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("a clock after 1970")
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("hiss-apple-mldsa-{}-{stamp}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create a new temporary directory");
        TempDir(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Write a new file (it must not exist), mode 0600.
pub fn write_new(path: &Path, bytes: &[u8]) {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap_or_else(|e| panic!("create {}: {e}", path.display()));
    f.write_all(bytes)
        .unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
}

/// Read a file, opened read-only.
pub fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

// ---- the child: brackets -----------------------------------------------------

/// The limits of a child's brackets.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// A call that has not returned after this long ends the process.
    pub hang: Duration,
    /// A bracket longer than this times its CryptoKit-call count stops the
    /// run; `None` for brackets that wait on a person.
    pub slow_per_call: Option<Duration>,
    /// No bracket starts once this much time has passed since `start`.
    pub budget: Duration,
}

/// Ordinary calls: 60 s budget + 30 s hang limit, under the parent's 120 s.
pub const ORDINARY: Limits = Limits {
    hang: Duration::from_secs(30),
    slow_per_call: Some(Duration::from_secs(5)),
    budget: Duration::from_secs(60),
};

/// Calls that wait on a person: 420 s budget + 120 s hang limit, under the
/// parent's 600 s.
pub const PROMPT: Limits = Limits {
    hang: Duration::from_secs(120),
    slow_per_call: None,
    budget: Duration::from_secs(420),
};

static LIMITS: OnceLock<Limits> = OnceLock::new();
static EPOCH: OnceLock<Instant> = OnceLock::new();
/// 0 when no call is in flight, else 1 + milliseconds since EPOCH at its start.
static IN_CALL_SINCE: AtomicU64 = AtomicU64::new(0);
static LABEL: Mutex<String> = Mutex::new(String::new());
static DONE: AtomicBool = AtomicBool::new(false);
static CALLS: AtomicU32 = AtomicU32::new(0);

unsafe extern "C" {
    /// POSIX `_exit`: ends the process at once, running no atexit handler.
    fn _exit(code: i32) -> !;
}

fn now_ms() -> u64 {
    EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}

fn limits() -> Limits {
    *LIMITS.get().expect("harness::start first")
}

/// Start the child's watchdog with `limits`. Once per process.
pub fn start(limits: Limits) {
    assert!(LIMITS.set(limits).is_ok(), "harness::start called twice");
    EPOCH.get_or_init(Instant::now);
    let deadline = (limits.budget + limits.hang).as_millis() as u64;
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_millis(50));
            if DONE.load(Ordering::SeqCst) {
                return;
            }
            let label = || {
                LABEL
                    .lock()
                    .map(|l| l.clone())
                    .unwrap_or_else(|_| "<label unavailable>".into())
            };
            let since = IN_CALL_SINCE.load(Ordering::SeqCst);
            if since != 0 && now_ms().saturating_sub(since) > limits.hang.as_millis() as u64 {
                let _ = writeln!(
                    std::io::stderr(),
                    "\nHANG: `{}` had not returned after {} s; ending the process (status 3). \
                     Nothing is retried.",
                    label(),
                    limits.hang.as_secs()
                );
                // SAFETY: `_exit` takes an int and never returns.
                unsafe { _exit(3) }
            }
            if now_ms() > deadline {
                let _ = writeln!(
                    std::io::stderr(),
                    "\nRUN DEADLINE passed (last call `{}`); ending the process (status 4).",
                    label()
                );
                // SAFETY: as above.
                unsafe { _exit(4) }
            }
        }
    });
}

/// Stop the watchdog, at the end of a passing run.
pub fn finish() {
    DONE.store(true, Ordering::SeqCst);
}

/// CryptoKit calls bracketed so far.
pub fn calls() -> u32 {
    CALLS.load(Ordering::SeqCst)
}

/// One Objective-C autorelease pool, pushed on creation and drained on drop,
/// on the calling thread.
#[cfg(target_vendor = "apple")]
struct Pool(*mut std::ffi::c_void);

#[cfg(target_vendor = "apple")]
#[link(name = "objc")]
unsafe extern "C" {
    fn objc_autoreleasePoolPush() -> *mut std::ffi::c_void;
    fn objc_autoreleasePoolPop(pool: *mut std::ffi::c_void);
}

#[cfg(target_vendor = "apple")]
impl Pool {
    fn new() -> Self {
        // SAFETY: takes no argument; returns the token to pop later.
        Pool(unsafe { objc_autoreleasePoolPush() })
    }
}

#[cfg(target_vendor = "apple")]
impl Drop for Pool {
    fn drop(&mut self) {
        // SAFETY: the token came from the push in `Pool::new` on this thread;
        // pools are nested one per bracket, so pops are in reverse order.
        unsafe { objc_autoreleasePoolPop(self.0) }
    }
}

#[cfg(not(target_vendor = "apple"))]
struct Pool;

#[cfg(not(target_vendor = "apple"))]
impl Pool {
    fn new() -> Self {
        Pool
    }
}

/// Bracket one public call that makes `cryptokit_calls` CryptoKit calls.
/// Panics, with the label only, if the run budget is spent before it, or if it
/// was slower than the slow-call limit.
pub fn call<T>(label: &str, cryptokit_calls: u32, f: impl FnOnce() -> T) -> T {
    let limits = limits();
    let elapsed = Duration::from_millis(now_ms() - 1);
    assert!(
        elapsed < limits.budget,
        "run budget spent before `{label}`; no call made"
    );
    println!("-> {label} ({cryptokit_calls} CryptoKit call(s))");
    let _ = std::io::stdout().flush();
    *LABEL.lock().unwrap() = label.to_owned();
    IN_CALL_SINCE.store(now_ms(), Ordering::SeqCst);
    let start = Instant::now();
    let out = {
        let _pool = Pool::new();
        f()
    };
    let took = start.elapsed();
    IN_CALL_SINCE.store(0, Ordering::SeqCst);
    CALLS.fetch_add(cryptokit_calls, Ordering::SeqCst);
    println!("   {label}: {:.3} ms", took.as_secs_f64() * 1e3);
    if let Some(per_call) = limits.slow_per_call {
        assert!(
            took <= per_call * cryptokit_calls,
            "`{label}` took longer than its slow-call limit; stopping"
        );
    }
    out
}
