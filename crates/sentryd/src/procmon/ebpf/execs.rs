//! The tracking of execs, so that a connection is given to the program that
//! made it even when its process exits, or runs another program, right after
//! sending: by the time its first packet is queued, /proc shows nothing, or
//! the other program.
//!
//! Each exec is an image: the process that exec'd, and when. The kernel
//! keeps the image of each process (a forked child has its parent's), and
//! the probes of connections record it with the sender (see [`super::progs`]).
//! At each exec, the daemon reads what tells the new program (quickly, to be
//! done before a short-lived process is gone), and keeps it under the image:
//! the connection then finds its process as it was when it sent. The rest of
//! the details is read when a connection needs them.

use super::progs::{self, Layout, IMAGE_SIZE, IN_EXEC};
use super::sys::{self, ProgType, RingBuf};
use super::Owner;
use crate::procmon::Process;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::time::Instant;

/// Processes whose image the kernel keeps (the least recently used go first).
const MAX_PROCESSES: u32 = 32768;
/// Bytes of exec events: about 10000 that the daemon has not read yet.
const RING_SIZE: u32 = 256 * 1024;
/// Images whose processes the daemon keeps.
const MAX_KNOWN: usize = 1024;
/// Processes kept for an image: the one that exec'd and its forks.
const MAX_FORKS: usize = 64;

/// Which exec of which process a process runs the program of.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Image {
    /// The tgid (pid) of the process that exec'd.
    pub origin: u32,
    /// When (`CLOCK_MONOTONIC`, in ns): 0 when the image is not known (the
    /// process has not exec'd since the probes were loaded), `IN_EXEC` while
    /// it execs.
    pub at: u64,
}

impl Image {
    /// From an image as the programs write it.
    pub fn parse(b: &[u8]) -> Option<Image> {
        Some(Image {
            origin: u32::from_ne_bytes(b.get(0..4)?.try_into().ok()?),
            at: u64::from_ne_bytes(b.get(8..16)?.try_into().ok()?),
        })
    }
}

/// The process that sent a connection's first packet, as it was then.
#[derive(Debug)]
pub enum Sender {
    /// Read at its exec, or after while it still ran the same program.
    Known(Arc<Process>),
    /// It has not exec'd since the probes were loaded, or execs are not
    /// tracked: what /proc shows of it.
    Untracked,
    /// It was in exec, or it has exited or exec'd since without having
    /// been read.
    Unknown,
}

/// The processes read at their exec, by image.
#[derive(Default)]
struct Known {
    images: HashMap<Image, Entry>,
}

struct Entry {
    /// The process that exec'd first (normally), then forks of it; with
    /// whether all their details were read (or only the quick read).
    procs: Vec<(Arc<Process>, bool)>,
    used: Instant,
}

impl Known {
    /// A process, and whether all its details were read.
    fn get(&mut self, pid: u32, image: Image) -> Option<(Arc<Process>, bool)> {
        let e = self.images.get_mut(&image)?;
        e.used = Instant::now();
        e.procs.iter().find(|(p, _)| p.pid == i64::from(pid)).cloned()
    }

    /// A process of `image`, preferably the one that exec'd.
    fn any(&self, image: Image) -> Option<Arc<Process>> {
        let procs = &self.images.get(&image)?.procs;
        procs
            .iter()
            .find(|(p, _)| p.pid == i64::from(image.origin))
            .or(procs.first())
            .map(|(p, _)| p.clone())
    }

    fn has(&self, image: Image) -> bool {
        self.images.contains_key(&image)
    }

    fn add(&mut self, image: Image, p: Arc<Process>, complete: bool) {
        if !self.images.contains_key(&image) && self.images.len() >= MAX_KNOWN {
            // the least recently used quarter
            let mut used: Vec<(Image, Instant)> = self.images.iter().map(|(i, e)| (*i, e.used)).collect();
            used.sort_by_key(|(_, t)| *t);
            for (i, _) in &used[..MAX_KNOWN / 4] {
                self.images.remove(i);
            }
        }
        let e = self.images.entry(image).or_insert_with(|| Entry {
            procs: Vec::new(),
            used: Instant::now(),
        });
        e.used = Instant::now();
        match e.procs.iter().position(|(q, _)| q.pid == p.pid) {
            Some(i) => e.procs[i] = (p, complete),
            None => {
                if e.procs.len() >= MAX_FORKS {
                    e.procs.remove(1);
                }
                e.procs.push((p, complete));
            }
        }
    }
}

/// What the reader of exec events and the lookups of connections share.
pub struct Tracker {
    /// The kernel's map of images, by tgid.
    images: OwnedFd,
    ring: Mutex<RingBuf>,
    /// The ring buffer's descriptor, to wait on it without its lock.
    ring_fd: RawFd,
    known: Mutex<Known>,
}

impl Tracker {
    /// The image of `pid` as the kernel has it now, None when it has none.
    fn image_of(&self, pid: u32) -> Option<Image> {
        let mut v = [0u8; IMAGE_SIZE];
        match sys::lookup(&self.images, &pid.to_ne_bytes(), &mut v) {
            Ok(true) => Image::parse(&v),
            _ => None,
        }
    }

    /// Reads `pid` in /proc (with `how`), if it runs `image` before and
    /// after (the start of an exec changes its image before its program).
    fn read(&self, pid: u32, image: Image, how: fn(i64) -> Result<Process, String>) -> Option<Process> {
        if self.image_of(pid) != Some(image) {
            return None;
        }
        let p = how(i64::from(pid)).ok()?;
        (self.image_of(pid) == Some(image)).then_some(p)
    }

    /// Reads the processes that exec'd since the last call. (Lookups wait
    /// for it: a process the reader is reading is not looked for in vain.)
    fn drain(&self) -> usize {
        let mut ring = self.ring.lock();
        let mut execs = Vec::new();
        ring.consume(&mut |r| execs.extend(Image::parse(r)));
        for &image in &execs {
            if self.known.lock().has(image) {
                continue;
            }
            if let Some(p) = self.read(image.origin, image, Process::read_image) {
                self.known.lock().add(image, Arc::new(p), false);
            }
        }
        execs.len()
    }

    /// The process that sent as `owner`, as it was then.
    pub fn sender(&self, owner: &Owner) -> Sender {
        let (pid, image) = (owner.pid, owner.image);
        match image.at {
            0 => return Sender::Untracked,
            IN_EXEC => return Sender::Unknown,
            _ => {}
        }
        let known = || self.known.lock().get(pid, image);
        let (quick, complete) = match known().or_else(|| {
            self.drain();
            known()
        }) {
            Some(found) => found,
            None => {
                // A process forked from the one that exec'd, or whose exec
                // event was lost: it may still run that program.
                let parent = self.known.lock().any(image);
                match parent {
                    Some(parent) => (Arc::new(parent.fork_of(i64::from(pid))), false),
                    None => {
                        let Some(p) = self.read(pid, image, Process::from_pid) else {
                            return Sender::Unknown;
                        };
                        let p = Arc::new(p);
                        self.known.lock().add(image, p.clone(), true);
                        return Sender::Known(p);
                    }
                }
            }
        };
        if complete {
            return Sender::Known(quick);
        }
        // All the details, if it still runs that program; else what was
        // read quickly, with its parents (still there, mostly).
        let p = Arc::new(self.read(pid, image, Process::from_pid).unwrap_or_else(|| {
            let mut p = (*quick).clone();
            p.uid = i64::from(owner.uid);
            p.build_tree();
            p
        }));
        self.known.lock().add(image, p.clone(), true);
        Sender::Known(p)
    }

    /// Whether `pid`, not seen exec'ing when it sent, has begun an exec
    /// since: /proc then shows another program than the one that sent.
    pub fn exec_since(&self, pid: u32) -> bool {
        self.image_of(pid).is_some()
    }
}

/// The programs that track execs and the thread that reads their events;
/// dropping it stops them.
pub struct Tracking {
    tracker: Arc<Tracker>,
    /// (program, its attachment)
    _programs: Vec<(OwnedFd, OwnedFd)>,
    stop: OwnedFd,
    reader: Option<std::thread::JoinHandle<()>>,
}

fn eventfd() -> io::Result<OwnedFd> {
    // SAFETY: eventfd(2) with valid flags; the descriptor is ours.
    let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just returned by the kernel, owned by no one else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

impl Tracking {
    /// Loads and attaches the programs, and starts reading their events.
    pub fn start(l: &Layout, read_helper: i32, kern_version: u32) -> Result<Tracking, String> {
        let images = sys::create_lru_hash("sentry_images", 4, IMAGE_SIZE as u32, MAX_PROCESSES)
            .map_err(|e| format!("unable to create the images map: {e}"))?;
        let ring = sys::create_ringbuf("sentry_execs", RING_SIZE).map_err(|e| match e.raw_os_error() {
            Some(libc::EINVAL) => format!("the kernel has no BPF ring buffer (Linux 5.8): {e}"),
            _ => format!("unable to create the ring buffer: {e}"),
        })?;
        let (img, rb) = (images.as_raw_fd(), ring.as_raw_fd());
        let load = |name: &str, prog_type, insns: Result<Vec<_>, String>| {
            sys::load_program(name, prog_type, &insns?, kern_version).map_err(|e| format!("{name}: not loaded: {e}"))
        };
        let mut programs = Vec::new();
        // In this order. Forks first: from then on, a process has the image
        // of its parent or none, never one a dead process left under its
        // pid. Then the start of execs, before their end: the image of a
        // process is "in exec" from the point of no return of each exec.
        let prog = load(
            "sentry_fork",
            ProgType::RawTracepoint,
            progs::forked(l, img, read_helper),
        )?;
        let link = sys::attach_raw_tracepoint(&prog, "sched_process_fork")
            .map_err(|e| format!("sched_process_fork: not attached: {e}"))?;
        programs.push((prog, link));
        let prog = load("sentry_exec0", ProgType::Kprobe, progs::exec_begins(img))?;
        let mut attached = Err("no function".to_string());
        for func in ["begin_new_exec", "flush_old_exec"] {
            attached = sys::attach_kprobe(&prog, func).map_err(|e| format!("{func}: not attached: {e}"));
            if attached.is_ok() {
                break;
            }
        }
        programs.push((prog, attached?));
        let prog = load("sentry_exec", ProgType::RawTracepoint, progs::exec_done(img, rb))?;
        let link = sys::attach_raw_tracepoint(&prog, "sched_process_exec")
            .map_err(|e| format!("sched_process_exec: not attached: {e}"))?;
        programs.push((prog, link));
        let ring = RingBuf::new(ring, RING_SIZE as usize).map_err(|e| format!("unable to map the ring buffer: {e}"))?;
        let tracker = Arc::new(Tracker {
            images,
            ring_fd: rb,
            ring: Mutex::new(ring),
            known: Mutex::default(),
        });
        let stop = eventfd().map_err(|e| format!("eventfd: {e}"))?;
        let (t, stop_fd) = (tracker.clone(), stop.as_raw_fd());
        let reader = std::thread::Builder::new()
            .name("ebpf-execs".into())
            .spawn(move || loop {
                match sys::wait_readable(t.ring_fd, stop_fd) {
                    Ok(true) => {
                        t.drain();
                    }
                    Ok(false) => break,
                    Err(e) => {
                        crate::warning!("[ebpf] exec events: {}", e);
                        break;
                    }
                }
            })
            .map_err(|e| format!("unable to start the reader of exec events: {e}"))?;
        Ok(Tracking {
            tracker,
            _programs: programs,
            stop,
            reader: Some(reader),
        })
    }

    pub fn tracker(&self) -> Arc<Tracker> {
        self.tracker.clone()
    }

    /// The images map, for the probes of connections.
    pub fn images_fd(&self) -> RawFd {
        self.tracker.images.as_raw_fd()
    }
}

impl Drop for Tracking {
    fn drop(&mut self) {
        let one = 1u64;
        // SAFETY: an 8-byte write to our eventfd, from a valid u64.
        unsafe { libc::write(self.stop.as_raw_fd(), &one as *const u64 as *const libc::c_void, 8) };
        if let Some(r) = self.reader.take() {
            let _ = r.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(pid: i64, path: &str) -> Arc<Process> {
        let mut p = Process::empty(pid, "");
        p.path = path.into();
        Arc::new(p)
    }

    #[test]
    fn image_layout() {
        let mut b = [0u8; IMAGE_SIZE];
        b[0..4].copy_from_slice(&4242u32.to_ne_bytes());
        b[8..16].copy_from_slice(&7u64.to_ne_bytes());
        assert_eq!(Image::parse(&b), Some(Image { origin: 4242, at: 7 }));
        assert_eq!(Image::parse(&b[..8]), None);
    }

    /// The processes of an image: the one that exec'd, its forks; the least
    /// recently used images go first.
    #[test]
    fn known_images() {
        let mut k = Known::default();
        let a = Image { origin: 10, at: 1 };
        assert!(k.get(10, a).is_none() && k.any(a).is_none());
        k.add(a, process(11, "/fork-read-first"), true);
        k.add(a, process(10, "/bin/a"), false);
        assert_eq!(
            k.get(10, a).map(|(p, c)| (p.path.clone(), c)),
            Some(("/bin/a".into(), false))
        );
        assert_eq!(k.get(11, a).unwrap().0.path, "/fork-read-first");
        assert!(k.get(12, a).is_none(), "another process of the image, not read");
        assert_eq!(k.any(a).unwrap().pid, 10, "the one that exec'd");
        assert!(
            k.get(10, Image { origin: 10, at: 2 }).is_none(),
            "another exec of the same process"
        );
        k.add(a, process(10, "/bin/a2"), true);
        assert_eq!(k.images[&a].procs.len(), 2, "replaced");
        assert_eq!(
            k.get(10, a).map(|(p, c)| (p.path.clone(), c)),
            Some(("/bin/a2".into(), true))
        );
        for pid in 100..100 + MAX_FORKS as i64 {
            k.add(a, process(pid, "/bin/a"), true);
        }
        assert_eq!(k.images[&a].procs.len(), MAX_FORKS);
        assert_eq!(k.images[&a].procs[0].0.pid, 11, "the first one stays");
        for at in 2..=MAX_KNOWN as u64 {
            k.add(Image { origin: 1, at }, process(1, "/x"), true);
        }
        assert_eq!(k.images.len(), MAX_KNOWN);
        k.get(10, a);
        k.add(Image { origin: 1, at: 0xffff }, process(1, "/y"), true);
        assert_eq!(k.images.len(), MAX_KNOWN - MAX_KNOWN / 4 + 1);
        assert!(k.has(a), "used lately: kept");
        assert!(!k.has(Image { origin: 1, at: 2 }), "the oldest went");
    }
}
