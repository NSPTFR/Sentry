//! The `ebpf` process monitor. Kprobes record which process opens each TCP
//! connection and sends each UDP datagram, under the connection's addresses
//! and ports; the daemon reads it back when the first packet is queued.
//! Unlike the `/proc` scan, it costs one map lookup and also finds the
//! processes that are gone by then, or whose socket is.
//!
//! Other programs track execs (Linux 5.8), so that the process found is the
//! program that sent, also when it has exited or exec'd since (see
//! [`execs`]).
//!
//! The probes are assembled here and fitted to the running kernel with its
//! BTF, so the daemon needs no BPF compiler nor object files. A connection
//! the probes did not see (opened before the daemon started, of another
//! protocol) is looked up in /proc, as with the `proc` method.

mod asm;
pub mod btf;
mod execs;
mod progs;
mod sys;

pub use execs::{Image, Sender};
use parking_lot::RwLock;
use progs::{
    AF_INET, AF_INET6, KEY_SIZE, K_DADDR, K_DPORT, K_FAMILY, K_NETNS, K_PROTO, K_SADDR, K_SPORT, VALUE_SIZE, V_IMAGE,
};
use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;

/// Connections recorded at once; the least recently used go first.
const MAX_ENTRIES: u32 = 16384;
const LOCKDOWN: &str = "/sys/kernel/security/lockdown";

/// The task that opened a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    pub pid: u32,
    pub uid: u32,
    /// The program it ran (zeroes when execs are not tracked).
    pub image: Image,
}

pub struct Monitor {
    map: OwnedFd,
    /// (program, the kprobe event it is attached to): closing them detaches it.
    _probes: Vec<(OwnedFd, OwnedFd)>,
    /// Inode of this daemon's network namespace, as the probes record it
    /// (0 if the kernel has no namespaces).
    netns: u32,
    /// Or why execs are not tracked.
    execs: Result<execs::Tracking, String>,
}

/// `LINUX_VERSION_CODE` of the running kernel, and whether it has
/// `bpf_probe_read_kernel` (Linux 5.5).
fn kernel_version() -> (u32, bool) {
    let release = crate::core::kernel_release();
    let mut n = release
        .split(|c: char| !c.is_ascii_digit())
        .map(|p| p.parse::<u32>().unwrap_or(0));
    let (a, b, c) = (n.next().unwrap_or(0), n.next().unwrap_or(0), n.next().unwrap_or(0));
    ((a << 16) | (b << 8) | c.min(255), (a, b) >= (5, 5))
}

fn check_lockdown() -> Result<(), String> {
    match std::fs::read_to_string(LOCKDOWN) {
        Ok(mode) if mode.contains("[confidentiality]") => {
            Err("the kernel is locked down (confidentiality): BPF programs cannot read its memory".into())
        }
        _ => Ok(()),
    }
}

impl Monitor {
    /// Loads and attaches the probes.
    pub fn load() -> Result<Monitor, String> {
        let args = progs::ARGS.ok_or("not available on this architecture")?;
        check_lockdown()?;
        let layout = btf::Btf::load(btf::VMLINUX)
            .map_err(|e| format!("the kernel has no type information (CONFIG_DEBUG_INFO_BTF): {e}"))
            .and_then(|b| progs::Layout::from_btf(&b))?;
        crate::debug!("[ebpf] kernel structures: {:?}", layout);
        let netns = match layout.netns {
            Some(_) => std::fs::metadata("/proc/self/ns/net")
                .map_err(|e| format!("/proc/self/ns/net: {e}"))?
                .ino() as u32,
            None => 0,
        };
        sys::raise_memlock();
        let map = sys::create_lru_hash("sentry_conns", KEY_SIZE as u32, VALUE_SIZE as u32, MAX_ENTRIES).map_err(
            |e| match e.raw_os_error() {
                Some(libc::EPERM) => format!("{e}: loading BPF programs needs root (CAP_BPF and CAP_PERFMON)"),
                _ => format!("unable to create the connections map: {e}"),
            },
        )?;
        let (kern_version, has_read_kernel) = kernel_version();
        let read = if has_read_kernel {
            progs::PROBE_READ_KERNEL
        } else {
            progs::PROBE_READ
        };
        let execs = execs::Tracking::start(&layout, read, kern_version);
        if let Err(e) = &execs {
            crate::warning!(
                "[ebpf] execs are not tracked ({}): a process that exits or execs right after sending may not be found",
                e
            );
        }
        let maps = progs::Maps {
            conns: std::os::fd::AsRawFd::as_raw_fd(&map),
            images: execs.as_ref().ok().map(execs::Tracking::images_fd),
        };
        let mut probes = Vec::new();
        let list: [(&str, &str, progs::Program); 3] = [
            ("sentry_tcp", "tcp_connect", progs::tcp_connect),
            ("sentry_udp", "udp_sendmsg", progs::udp_sendmsg),
            ("sentry_udp6", "udpv6_sendmsg", progs::udpv6_sendmsg),
        ];
        for (name, func, program) in list {
            if func == "udpv6_sendmsg" && layout.v6.is_none() {
                crate::debug!("[ebpf] the kernel has no IPv6: {} not probed", func);
                continue;
            }
            let attached = program(&layout, maps, read, args).and_then(|insns| {
                let prog = sys::load_program(name, sys::ProgType::Kprobe, &insns, kern_version)
                    .map_err(|e| format!("not loaded: {e}"))?;
                let event = sys::attach_kprobe(&prog, func).map_err(|e| format!("not attached: {e}"))?;
                Ok((prog, event))
            });
            match attached {
                Ok(p) => probes.push(p),
                // (ipv6 can be a module, not loaded)
                Err(e) if func == "udpv6_sendmsg" => {
                    crate::warning!(
                        "[ebpf] {}: {}; the processes of IPv6 datagrams are looked up in /proc",
                        func,
                        e
                    )
                }
                Err(e) => return Err(format!("probe of {func}: {e}")),
            }
        }
        crate::debug!(
            "[ebpf] {} probes attached, execs {}tracked",
            probes.len(),
            if execs.is_ok() { "" } else { "not " }
        );
        Ok(Monitor {
            map,
            _probes: probes,
            netns,
            execs,
        })
    }

    /// Whether the programs that track execs are loaded, or why not.
    pub fn tracks_execs(&self) -> Result<(), &str> {
        self.execs.as_ref().map(|_| ()).map_err(String::as_str)
    }

    fn tracker(&self) -> Option<Arc<execs::Tracker>> {
        self.execs.as_ref().ok().map(execs::Tracking::tracker)
    }

    /// The process that sent as `owner` (from [`Monitor::lookup`]), as it was
    /// then.
    pub fn sender(&self, owner: &Owner) -> Sender {
        self.tracker().map_or(Sender::Untracked, |t| t.sender(owner))
    }

    /// Whether `pid` has begun an exec since the probes were loaded.
    pub fn exec_since(&self, pid: u32) -> bool {
        self.tracker().is_some_and(|t| t.exec_since(pid))
    }

    /// The task that sent the first packet of a connection, as the probes
    /// recorded it. `proto` is IPPROTO_TCP or IPPROTO_UDP.
    pub fn lookup(&self, proto: u8, src: &IpAddr, sport: u16, dst: &IpAddr, dport: u16) -> Option<Owner> {
        let mut key = [0u8; KEY_SIZE];
        match (src, dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                key[K_DADDR..K_DADDR + 4].copy_from_slice(&d.octets());
                key[K_SADDR..K_SADDR + 4].copy_from_slice(&s.octets());
                key[K_FAMILY] = AF_INET;
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                key[K_DADDR..K_DADDR + 16].copy_from_slice(&d.octets());
                key[K_SADDR..K_SADDR + 16].copy_from_slice(&s.octets());
                key[K_FAMILY] = AF_INET6;
            }
            _ => return None,
        }
        key[K_NETNS..K_NETNS + 4].copy_from_slice(&self.netns.to_ne_bytes());
        key[K_SPORT..K_SPORT + 2].copy_from_slice(&sport.to_ne_bytes());
        key[K_DPORT..K_DPORT + 2].copy_from_slice(&dport.to_be_bytes());
        key[K_PROTO] = proto;
        let mut value = [0u8; VALUE_SIZE];
        for unbound in [false, true] {
            // then as a datagram of a socket bound to no address
            if unbound {
                key[K_SADDR..K_SADDR + 16].fill(0);
            }
            match sys::lookup(&self.map, &key, &mut value) {
                Ok(true) => {
                    return Some(Owner {
                        pid: u32::from_ne_bytes(value[0..4].try_into().ok()?),
                        uid: u32::from_ne_bytes(value[4..8].try_into().ok()?),
                        image: Image::parse(&value[V_IMAGE..])?,
                    })
                }
                Ok(false) => {}
                Err(e) => {
                    crate::debug!("[ebpf] lookup error: {}", e);
                    return None;
                }
            }
        }
        None
    }
}

static MONITOR: RwLock<Option<Monitor>> = RwLock::new(None);

/// Loads the probes, unless they are.
pub fn start() -> Result<(), String> {
    let mut m = MONITOR.write();
    if m.is_none() {
        *m = Some(Monitor::load()?);
        crate::info!("[ebpf] process monitor started");
    }
    Ok(())
}

/// Removes the probes, if they are loaded.
pub fn stop() {
    if MONITOR.write().take().is_some() {
        crate::info!("[ebpf] process monitor stopped");
    }
}

pub fn running() -> bool {
    MONITOR.read().is_some()
}

/// The task that opened a connection (`protocol` as the packet parser
/// names them), if the probes are loaded and saw it.
pub fn lookup(protocol: &str, src: &IpAddr, sport: u16, dst: &IpAddr, dport: u16) -> Option<Owner> {
    let proto = match protocol {
        "tcp" | "tcp6" => progs::IPPROTO_TCP,
        // (UDP-Lite is sent by udp_sendmsg too)
        "udp" | "udp6" | "udplite" | "udplite6" => progs::IPPROTO_UDP,
        _ => return None,
    };
    MONITOR.read().as_ref()?.lookup(proto, src, sport, dst, dport)
}

/// The process that sent as `owner` (from [`lookup`]), as it was then.
pub fn sender(owner: &Owner) -> Sender {
    // (not under the lock: it may read /proc)
    let tracker = MONITOR.read().as_ref().and_then(Monitor::tracker);
    tracker.map_or(Sender::Untracked, |t| t.sender(owner))
}

/// Whether `pid` has begun an exec since the probes were loaded.
pub fn exec_since(pid: u32) -> bool {
    let tracker = MONITOR.read().as_ref().and_then(Monitor::tracker);
    tracker.is_some_and(|t| t.exec_since(pid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs_fit_this_kernel() {
        let Ok(b) = btf::Btf::load(btf::VMLINUX) else {
            eprintln!("no {}: skipped", btf::VMLINUX);
            return;
        };
        let layout = progs::Layout::from_btf(&b).unwrap();
        assert!(layout.task.is_some(), "task_struct.pid and tgid");
        let args = progs::ARGS.unwrap_or([0, 8]);
        for images in [None, Some(4)] {
            let maps = progs::Maps { conns: 3, images };
            for program in [progs::tcp_connect, progs::udp_sendmsg, progs::udpv6_sendmsg] as [progs::Program; 3] {
                let insns = program(&layout, maps, progs::PROBE_READ_KERNEL, args).unwrap();
                assert!(insns.len() < 200, "{}", insns.len());
            }
        }
        for insns in [
            progs::exec_begins(4),
            progs::exec_done(4, 5),
            progs::forked(&layout, 4, progs::PROBE_READ_KERNEL),
        ] {
            assert!(insns.unwrap().len() < 100);
        }
    }

    #[test]
    fn kernel_version_code() {
        let (code, _) = kernel_version();
        assert!(code >= 3 << 16, "{code:x}");
    }
}
