//! The `bpf(2)` and `perf_event_open(2)` calls the monitor makes: hash maps
//! and a ring buffer, programs loaded from instructions, and the kprobes and
//! tracepoints they are attached to.

use super::asm::Insn;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

const BPF_MAP_CREATE: i32 = 0;
const BPF_MAP_LOOKUP_ELEM: i32 = 1;
const BPF_PROG_LOAD: i32 = 5;
const BPF_RAW_TRACEPOINT_OPEN: i32 = 17;

const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
const BPF_MAP_TYPE_RINGBUF: u32 = 27;
const BPF_PROG_TYPE_KPROBE: u32 = 2;
const BPF_PROG_TYPE_RAW_TRACEPOINT: u32 = 17;

/// `struct bpf_ringbuf_hdr`: the length of the record, with these flags,
/// and a page offset.
const RINGBUF_HDR_LEN: usize = 8;
const RINGBUF_BUSY: u32 = 1 << 31;
const RINGBUF_DISCARD: u32 = 1 << 30;

const PERF_FLAG_FD_CLOEXEC: libc::c_ulong = 8;
/// `_IO('$', 0)` and `_IOW('$', 8, __u32)`
const PERF_EVENT_IOC_ENABLE: libc::c_ulong = 0x2400;
const PERF_EVENT_IOC_SET_BPF: libc::c_ulong = 0x4004_2408;

const KPROBE_PMU_TYPE: &str = "/sys/bus/event_source/devices/kprobe/type";

/// Size of the verifier log asked for when a program is refused.
const LOG_SIZE: usize = 1 << 20;

#[repr(C)]
#[derive(Default)]
struct MapCreateAttr {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    inner_map_fd: u32,
    numa_node: u32,
    map_name: [u8; 16],
}

#[repr(C)]
#[derive(Default)]
struct MapElemAttr {
    map_fd: u32,
    _pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

#[repr(C)]
#[derive(Default)]
struct RawTracepointAttr {
    name: u64,
    prog_fd: u32,
    _pad: u32,
}

#[repr(C)]
#[derive(Default)]
struct ProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
}

/// `struct perf_event_attr` up to `config2`, padded to `PERF_ATTR_SIZE_VER5`.
#[repr(C)]
#[derive(Default)]
struct PerfEventAttr {
    type_: u32,
    size: u32,
    config: u64,
    sample_period: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64,
    wakeup_events: u32,
    bp_type: u32,
    /// For a kprobe: the name of the function.
    config1: u64,
    /// For a kprobe: the offset in that function.
    config2: u64,
    _rest: [u64; 5],
}

fn bpf<T>(cmd: i32, attr: &mut T) -> io::Result<i32> {
    // SAFETY: `attr` is a `#[repr(C)]` prefix of `union bpf_attr` for `cmd`,
    // valid for the size given; pointers it holds outlive the call.
    let r = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            attr as *mut T as *mut libc::c_void,
            std::mem::size_of::<T>() as u32,
        )
    };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r as i32)
    }
}

/// Takes ownership of a descriptor a call returned.
fn owned(fd: i32) -> OwnedFd {
    // SAFETY: `fd` was just returned by the kernel and is owned by no one else.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

/// A name the kernel shows in `bpftool` listings (15 characters at most).
fn object_name(name: &str) -> [u8; 16] {
    let mut b = [0u8; 16];
    for (d, s) in b.iter_mut().zip(name.bytes().take(15)) {
        *d = s;
    }
    b
}

/// Before Linux 5.11, maps and programs are charged to `RLIMIT_MEMLOCK`,
/// which is small by default.
pub fn raise_memlock() {
    let unlimited = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: plain setrlimit(2) call with a valid struct; failure is harmless.
    unsafe {
        libc::setrlimit(libc::RLIMIT_MEMLOCK, &unlimited);
    }
}

fn create_map(name: &str, map_type: u32, key_size: u32, value_size: u32, max_entries: u32) -> io::Result<OwnedFd> {
    let mut attr = MapCreateAttr {
        map_type,
        key_size,
        value_size,
        max_entries,
        map_name: object_name(name),
        ..Default::default()
    };
    bpf(BPF_MAP_CREATE, &mut attr).map(owned)
}

pub fn create_lru_hash(name: &str, key_size: u32, value_size: u32, max_entries: u32) -> io::Result<OwnedFd> {
    create_map(name, BPF_MAP_TYPE_LRU_HASH, key_size, value_size, max_entries)
}

/// A ring buffer of `size` bytes, a power of 2 and a multiple of the page
/// size (Linux 5.8).
pub fn create_ringbuf(name: &str, size: u32) -> io::Result<OwnedFd> {
    create_map(name, BPF_MAP_TYPE_RINGBUF, 0, 0, size)
}

/// Whether the map has `key`, its value then copied to `value`.
pub fn lookup(map: &OwnedFd, key: &[u8], value: &mut [u8]) -> io::Result<bool> {
    let mut attr = MapElemAttr {
        map_fd: map.as_raw_fd() as u32,
        key: key.as_ptr() as u64,
        value: value.as_mut_ptr() as u64,
        ..Default::default()
    };
    match bpf(BPF_MAP_LOOKUP_ELEM, &mut attr) {
        Ok(_) => Ok(true),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
        Err(e) => Err(e),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgType {
    Kprobe,
    /// Run at a tracepoint, with its arguments as they are (Linux 4.17).
    RawTracepoint,
}

/// Loads a program. When the verifier refuses it, the error has the end of
/// the verifier's log.
pub fn load_program(name: &str, prog_type: ProgType, insns: &[Insn], kern_version: u32) -> io::Result<OwnedFd> {
    let code: Vec<u8> = insns.iter().flat_map(Insn::encode).collect();
    let license = c"GPL";
    let attempt = |log: Option<&mut Vec<u8>>| {
        let mut attr = ProgLoadAttr {
            prog_type: match prog_type {
                ProgType::Kprobe => BPF_PROG_TYPE_KPROBE,
                ProgType::RawTracepoint => BPF_PROG_TYPE_RAW_TRACEPOINT,
            },
            insn_cnt: insns.len() as u32,
            insns: code.as_ptr() as u64,
            license: license.as_ptr() as u64,
            kern_version,
            prog_name: object_name(name),
            ..Default::default()
        };
        if let Some(log) = log {
            attr.log_level = 1;
            attr.log_size = log.len() as u32;
            attr.log_buf = log.as_mut_ptr() as u64;
        }
        bpf(BPF_PROG_LOAD, &mut attr).map(owned)
    };
    attempt(None).or_else(|first| {
        let mut log = vec![0u8; LOG_SIZE];
        match attempt(Some(&mut log)) {
            Ok(fd) => Ok(fd),
            Err(_) => {
                let end = log.iter().position(|b| *b == 0).unwrap_or(log.len());
                let text = String::from_utf8_lossy(&log[..end]);
                let tail: Vec<&str> = text.lines().rev().take(40).collect();
                let tail: Vec<&str> = tail.into_iter().rev().collect();
                Err(io::Error::new(first.kind(), format!("{first}\n{}", tail.join("\n"))))
            }
        }
    })
}

fn kprobe_pmu_type() -> io::Result<u32> {
    std::fs::read_to_string(KPROBE_PMU_TYPE)?
        .trim()
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("{KPROBE_PMU_TYPE}: not a number")))
}

/// Runs `prog` at each call of the kernel function `func`, until the
/// returned descriptor is closed.
pub fn attach_kprobe(prog: &OwnedFd, func: &str) -> io::Result<OwnedFd> {
    let name = CString::new(func).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut attr = PerfEventAttr {
        type_: kprobe_pmu_type()?,
        size: std::mem::size_of::<PerfEventAttr>() as u32,
        config1: name.as_ptr() as u64,
        ..Default::default()
    };
    // pid -1 and cpu 0: every process on every CPU, as for any kprobe
    let (pid, cpu, group): (libc::pid_t, libc::c_int, libc::c_int) = (-1, 0, -1);
    // SAFETY: `attr` is a valid perf_event_attr of the size it gives, and
    // the name it points to outlives the call.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            &mut attr as *mut PerfEventAttr,
            pid,
            cpu,
            group,
            PERF_FLAG_FD_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let event = owned(fd as i32);
    for (request, arg) in [
        (PERF_EVENT_IOC_SET_BPF, prog.as_raw_fd() as libc::c_ulong),
        (PERF_EVENT_IOC_ENABLE, 0),
    ] {
        // SAFETY: ioctls of a perf event descriptor we own, with integer arguments.
        if unsafe { libc::ioctl(event.as_raw_fd(), request as _, arg) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(event)
}

/// Runs `prog` at each hit of the tracepoint `name`, until the returned
/// descriptor is closed.
pub fn attach_raw_tracepoint(prog: &OwnedFd, name: &str) -> io::Result<OwnedFd> {
    let name = CString::new(name).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut attr = RawTracepointAttr {
        name: name.as_ptr() as u64,
        prog_fd: prog.as_raw_fd() as u32,
        _pad: 0,
    };
    bpf(BPF_RAW_TRACEPOINT_OPEN, &mut attr).map(owned)
}

/// The reading side of a ring buffer map: the records its programs commit,
/// in order.
pub struct RingBuf {
    _map: OwnedFd,
    /// The page of the consumer's position (read-write).
    consumer: *mut libc::c_void,
    /// The page of the producer's position, then the data, mapped twice in
    /// a row so that a record that wraps around is contiguous (read-only).
    producer: *mut libc::c_void,
    size: usize,
    page: usize,
}

// SAFETY: the mappings are shared memory owned by the RingBuf, read through
// atomics; nothing ties them to the thread that made them.
unsafe impl Send for RingBuf {}

fn mmap(len: usize, prot: libc::c_int, fd: &OwnedFd, offset: usize) -> io::Result<*mut libc::c_void> {
    // SAFETY: a new shared mapping of a descriptor we own; nothing is
    // overwritten (no MAP_FIXED).
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            prot,
            libc::MAP_SHARED,
            fd.as_raw_fd(),
            offset as libc::off_t,
        )
    };
    if p == libc::MAP_FAILED {
        Err(io::Error::last_os_error())
    } else {
        Ok(p)
    }
}

impl RingBuf {
    /// Maps the ring buffer `map` of `size` bytes.
    pub fn new(map: OwnedFd, size: usize) -> io::Result<RingBuf> {
        // SAFETY: sysconf has no preconditions.
        let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(4096);
        let consumer = mmap(page, libc::PROT_READ | libc::PROT_WRITE, &map, 0)?;
        match mmap(page + 2 * size, libc::PROT_READ, &map, page) {
            Ok(producer) => Ok(RingBuf {
                _map: map,
                consumer,
                producer,
                size,
                page,
            }),
            Err(e) => {
                // SAFETY: the mapping made above, used by nothing else.
                unsafe { libc::munmap(consumer, page) };
                Err(e)
            }
        }
    }

    /// Hands the committed records to `f`, in order, then frees their place
    /// (`f` had better be quick). Returns how many there were.
    pub fn consume(&mut self, f: &mut dyn FnMut(&[u8])) -> usize {
        // SAFETY: the two positions are u64s at the start of their pages,
        // which the kernel updates atomically; the data that follows the
        // producer's page is 2 * size bytes, 8-byte aligned.
        let (cons, prod, data) = unsafe {
            (
                &*(self.consumer as *const AtomicU64),
                &*(self.producer as *const AtomicU64),
                (self.producer as *const u8).add(self.page),
            )
        };
        let mut n = 0;
        let mut pos = cons.load(Ordering::Acquire);
        loop {
            let mut count = |r: &[u8]| {
                n += 1;
                f(r)
            };
            // SAFETY: as above.
            let next = unsafe {
                walk(
                    data,
                    self.size as u64 - 1,
                    pos,
                    prod.load(Ordering::Acquire),
                    &mut count,
                )
            };
            if next == pos {
                return n;
            }
            cons.store(next, Ordering::Release);
            pos = next;
        }
    }
}

/// Waits until the ring buffer `ring` has records to read (true) or `stop`
/// is readable (false).
pub fn wait_readable(ring: RawFd, stop: RawFd) -> io::Result<bool> {
    let mut fds = [ring, stop].map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    loop {
        // SAFETY: poll(2) on an array of two pollfd we own.
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } >= 0 {
            return Ok(fds[1].revents == 0);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

impl Drop for RingBuf {
    fn drop(&mut self) {
        // SAFETY: the mappings `new` made, used by nothing else now.
        unsafe {
            libc::munmap(self.consumer, self.page);
            libc::munmap(self.producer, self.page + 2 * self.size);
        }
    }
}

/// Walks the records of a ring buffer's data (mapped twice in a row) from
/// the consumer's position `cons` up to the producer's, `prod`: hands those
/// committed and not discarded to `f`, and returns the position of the first
/// one not committed yet, or `prod`.
///
/// # Safety
/// `data` is valid for reads of `2 * (mask + 1)` bytes and 8-byte aligned;
/// the records between `cons` and `prod` have valid headers.
unsafe fn walk(data: *const u8, mask: u64, mut cons: u64, prod: u64, f: &mut dyn FnMut(&[u8])) -> u64 {
    while cons < prod {
        let hdr = data.add((cons & mask) as usize);
        let len = (*(hdr as *const AtomicU32)).load(Ordering::Acquire);
        if len & RINGBUF_BUSY != 0 {
            break;
        }
        let size = (len & !(RINGBUF_BUSY | RINGBUF_DISCARD)) as usize;
        if len & RINGBUF_DISCARD == 0 {
            f(std::slice::from_raw_parts(hdr.add(RINGBUF_HDR_LEN), size));
        }
        cons += ((RINGBUF_HDR_LEN + size + 7) & !7) as u64;
    }
    cons
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attribute_layouts() {
        // the sizes the kernel's headers give (bpf_attr prefixes, VER5)
        assert_eq!(std::mem::size_of::<MapCreateAttr>(), 44);
        assert_eq!(std::mem::size_of::<MapElemAttr>(), 32);
        assert_eq!(std::mem::size_of::<ProgLoadAttr>(), 64);
        assert_eq!(std::mem::size_of::<RawTracepointAttr>(), 16);
        assert_eq!(std::mem::size_of::<PerfEventAttr>(), 112);
        assert_eq!(&object_name("a_very_long_name_indeed")[..], b"a_very_long_nam\0");
    }

    const SIZE: usize = 64;

    /// Writes a record (header and payload) at `pos` of a ring's data, and
    /// in its second mapping.
    fn put(buf: &mut [u64; 2 * SIZE / 8], pos: usize, len: u32, payload: &[u8]) {
        // SAFETY: u8 has no alignment nor validity requirement; same memory.
        let bytes = unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, 2 * SIZE) };
        for (i, b) in len.to_le_bytes().iter().chain(&[0; 4]).chain(payload).enumerate() {
            bytes[(pos + i) % SIZE] = *b;
            bytes[(pos + i) % SIZE + SIZE] = *b;
        }
    }

    /// Records as the kernel lays them out (64 bytes of them at most at a
    /// time): committed, one wrapping around the end of the data, discarded,
    /// then one not committed yet.
    #[test]
    fn ring_records() {
        // u64s: the data is 8-byte aligned
        let mut buf = [0u64; 2 * SIZE / 8];
        let mask = SIZE as u64 - 1;
        put(&mut buf, 40, 3, b"abc"); // 8 + 3, rounded up: 16 bytes
        put(&mut buf, 56, 5, b"wraps"); // from 56 to 69: past the end
        put(&mut buf, 72 % SIZE, 2 | RINGBUF_DISCARD, b"xy");
        put(&mut buf, 88 % SIZE, 8, b"01234567");
        let mut seen = Vec::new();
        // SAFETY: `buf` holds 2 * SIZE bytes, 8-byte aligned, with valid headers.
        let pos = unsafe { walk(buf.as_ptr() as *const u8, mask, 40, 104, &mut |r| seen.push(r.to_vec())) };
        assert_eq!(seen, [&b"abc"[..], b"wraps", b"01234567"]);
        assert_eq!(pos, 104);
        // the next record, where the first was, is still being written
        put(&mut buf, 104 % SIZE, 1 | RINGBUF_BUSY, b"z");
        // SAFETY: as above.
        let pos = unsafe {
            walk(buf.as_ptr() as *const u8, mask, 104, 120, &mut |_| {
                panic!("not committed")
            })
        };
        assert_eq!(pos, 104, "stops at the record not committed yet");
    }
}
