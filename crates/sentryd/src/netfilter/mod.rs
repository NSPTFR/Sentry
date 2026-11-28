//! NFQUEUE client speaking nfnetlink directly (port of `daemon/netfilter`,
//! without the libnetfilter_queue C dependency).
//!
//! Verdicts are addressed by packet id, so a packet can be held (e.g. while
//! the user is asked) without blocking the rest of the queue.

use crate::netlink::{align4, Netlink, NLMSG_HDRLEN, NLM_F_ACK, NLM_F_REQUEST};
use crossbeam_channel::{Receiver, Sender};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const NETLINK_NETFILTER: i32 = 12;
const NFNL_SUBSYS_QUEUE: u16 = 3;
const NFQNL_MSG_PACKET: u16 = 0;
const NFQNL_MSG_VERDICT: u16 = 1;
const NFQNL_MSG_CONFIG: u16 = 2;

const NFQA_CFG_CMD: u16 = 1;
const NFQA_CFG_PARAMS: u16 = 2;
const NFQA_CFG_QUEUE_MAXLEN: u16 = 3;
const NFQA_CFG_MASK: u16 = 4;
const NFQA_CFG_FLAGS: u16 = 5;
const NFQNL_CFG_CMD_BIND: u8 = 1;
const NFQNL_CFG_CMD_UNBIND: u8 = 2;
const NFQNL_COPY_PACKET: u8 = 2;
const NFQA_CFG_F_UID_GID: u32 = 1 << 3;

const NFQA_PACKET_HDR: u16 = 1;
const NFQA_VERDICT_HDR: u16 = 2;
const NFQA_MARK: u16 = 3;
const NFQA_IFINDEX_INDEV: u16 = 5;
const NFQA_IFINDEX_OUTDEV: u16 = 6;
const NFQA_PAYLOAD: u16 = 10;
const NFQA_UID: u16 = 16;

const SOL_NETLINK: i32 = 270;
const NETLINK_NO_ENOBUFS: i32 = 5;

pub const DEFAULT_QUEUE_SIZE: u32 = 4096;
pub const DEFAULT_PACKET_SIZE: u32 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Drop,
    Accept,
    /// Send the packet to another queue.
    Queue(u16),
}

impl Verdict {
    fn code(self) -> u32 {
        match self {
            Verdict::Drop => 0,
            Verdict::Accept => 1,
            Verdict::Queue(n) => 3 | ((n as u32) << 16),
        }
    }
}

struct QueueInner {
    nl: Netlink,
    num: u16,
}

impl QueueInner {
    fn verdict(&self, id: u32, v: Verdict, mark: Option<u32>) -> io::Result<()> {
        let mut payload = nfgen(self.num);
        let mut hdr = Vec::with_capacity(8);
        hdr.extend_from_slice(&v.code().to_be_bytes());
        hdr.extend_from_slice(&id.to_be_bytes());
        put_attr(&mut payload, NFQA_VERDICT_HDR, &hdr);
        if let Some(m) = mark {
            put_attr(&mut payload, NFQA_MARK, &m.to_be_bytes());
        }
        let msg = Netlink::message((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT, NLM_F_REQUEST, 0, &payload);
        self.nl.send(&msg)
    }
}

/// Netfilter hooks a packet can be queued from (`enum nf_inet_hooks`).
pub const HOOK_LOCAL_IN: u8 = 1;
pub const HOOK_LOCAL_OUT: u8 = 3;

/// A packet waiting for a verdict. If dropped without one, it is accepted
/// (fail open, like upstream).
pub struct Packet {
    pub id: u32,
    /// The netfilter hook it was queued from.
    pub hook: u8,
    pub data: Vec<u8>,
    pub mark: u32,
    pub uid: Option<u32>,
    pub iface_in: u32,
    pub iface_out: u32,
    queue: Option<Arc<QueueInner>>,
    done: bool,
}

impl Packet {
    /// A packet not bound to any queue, for tests.
    pub fn detached(data: Vec<u8>) -> Packet {
        Packet {
            id: 0,
            hook: HOOK_LOCAL_OUT,
            data,
            mark: 0,
            uid: None,
            iface_in: 0,
            iface_out: 0,
            queue: None,
            done: false,
        }
    }

    fn issue(&mut self, v: Verdict, mark: Option<u32>) {
        if self.done {
            return;
        }
        self.done = true;
        if let Some(q) = &self.queue {
            if let Err(e) = q.verdict(self.id, v, mark) {
                crate::error!("error setting verdict on packet {}: {}", self.id, e);
            }
        }
    }

    pub fn set_verdict(&mut self, v: Verdict) {
        self.issue(v, None);
    }

    pub fn set_verdict_and_mark(&mut self, v: Verdict, mark: u32) {
        self.issue(v, if mark != 0 { Some(mark) } else { None });
    }

    pub fn has_verdict(&self) -> bool {
        self.done
    }
}

impl Drop for Packet {
    fn drop(&mut self) {
        if !self.done {
            crate::trace!("packet {} dropped without verdict, accepting", self.id);
            self.issue(Verdict::Accept, None);
        }
    }
}

fn nfgen(queue: u16) -> Vec<u8> {
    let mut v = vec![libc::AF_UNSPEC as u8, 0];
    v.extend_from_slice(&queue.to_be_bytes());
    v
}

fn put_attr(buf: &mut Vec<u8>, typ: u16, data: &[u8]) {
    let len = 4 + data.len();
    buf.extend_from_slice(&(len as u16).to_ne_bytes());
    buf.extend_from_slice(&typ.to_ne_bytes());
    buf.extend_from_slice(data);
    buf.resize(buf.len() + (align4(len) - len), 0);
}

/// Iterates over the netlink attributes in `buf`.
fn attrs(buf: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    let mut off = 0;
    std::iter::from_fn(move || {
        if off + 4 > buf.len() {
            return None;
        }
        let len = u16::from_ne_bytes([buf[off], buf[off + 1]]) as usize;
        let typ = u16::from_ne_bytes([buf[off + 2], buf[off + 3]]) & 0x3fff;
        if len < 4 || off + len > buf.len() {
            return None;
        }
        let data = &buf[off + 4..off + len];
        off += align4(len);
        Some((typ, data))
    })
}

fn be32(d: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(..4)?.try_into().ok()?))
}

/// Decodes a NFQNL_MSG_PACKET body (after the nlmsghdr).
fn parse_packet_msg(body: &[u8], q: &Arc<QueueInner>) -> Option<Packet> {
    let mut p = parse_packet(body)?;
    p.queue = Some(q.clone());
    Some(p)
}

/// The packet of a NFQNL_MSG_PACKET body, not bound to its queue yet.
fn parse_packet(body: &[u8]) -> Option<Packet> {
    let mut p = Packet::detached(Vec::new());
    let mut have_id = false;
    for (typ, data) in attrs(body.get(4..)?) {
        match typ {
            NFQA_PACKET_HDR => {
                // struct nfqnl_msg_packet_hdr: packet_id, hw_protocol, hook
                p.id = be32(data)?;
                p.hook = *data.get(6)?;
                have_id = true;
            }
            NFQA_MARK => p.mark = be32(data)?,
            NFQA_IFINDEX_INDEV => p.iface_in = be32(data)?,
            NFQA_IFINDEX_OUTDEV => p.iface_out = be32(data)?,
            NFQA_UID => p.uid = be32(data),
            NFQA_PAYLOAD => p.data = data.to_vec(),
            _ => {}
        }
    }
    // without an id there is nothing to give a verdict on
    have_id.then_some(p)
}

pub struct Queue {
    inner: Arc<QueueInner>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Queue {
    /// Binds to queue `num` and starts delivering packets to `tx`.
    pub fn new(num: u16, tx: Sender<Packet>) -> io::Result<Queue> {
        let mut nl = Netlink::open(NETLINK_NETFILTER)?;
        let fd = nl.raw_fd();
        let one: i32 = 1;
        let bufsize: i32 = (DEFAULT_QUEUE_SIZE * DEFAULT_PACKET_SIZE) as i32;
        // SAFETY: setsockopt with valid pointers to local ints.
        unsafe {
            libc::setsockopt(
                fd,
                SOL_NETLINK,
                NETLINK_NO_ENOBUFS,
                &one as *const _ as *const libc::c_void,
                4,
            );
            if libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUFFORCE,
                &bufsize as *const _ as *const libc::c_void,
                4,
            ) < 0
            {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    &bufsize as *const _ as *const libc::c_void,
                    4,
                );
            }
        }

        let cfg = |nl: &mut Netlink, attrs_buf: Vec<u8>| -> io::Result<()> {
            let mut payload = nfgen(num);
            payload.extend(attrs_buf);
            nl.request(
                (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG,
                NLM_F_REQUEST | NLM_F_ACK,
                &payload,
            )
            .map(|_| ())
        };

        let mut a = Vec::new();
        put_attr(&mut a, NFQA_CFG_CMD, &[NFQNL_CFG_CMD_BIND, 0, 0, 0]);
        cfg(&mut nl, a).map_err(|e| io::Error::new(e.kind(), format!("binding to queue {num}: {e}")))?;

        let mut a = Vec::new();
        let mut params = DEFAULT_PACKET_SIZE.to_be_bytes().to_vec();
        params.push(NFQNL_COPY_PACKET);
        put_attr(&mut a, NFQA_CFG_PARAMS, &params);
        put_attr(&mut a, NFQA_CFG_QUEUE_MAXLEN, &DEFAULT_QUEUE_SIZE.to_be_bytes());
        cfg(&mut nl, a)?;

        let mut a = Vec::new();
        put_attr(&mut a, NFQA_CFG_MASK, &NFQA_CFG_F_UID_GID.to_be_bytes());
        put_attr(&mut a, NFQA_CFG_FLAGS, &NFQA_CFG_F_UID_GID.to_be_bytes());
        if let Err(e) = cfg(&mut nl, a) {
            crate::warning!("queue {}: unable to request packet uid/gid: {}", num, e);
        }

        let inner = Arc::new(QueueInner { nl, num });
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let inner = inner.clone();
            let stop = stop.clone();
            std::thread::Builder::new()
                .name(format!("nfqueue-{num}"))
                .spawn(move || run(inner, stop, tx))?
        };
        Ok(Queue {
            inner,
            stop,
            thread: Some(thread),
        })
    }

    pub fn num(&self) -> u16 {
        self.inner.num
    }

    pub fn close(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let mut payload = nfgen(self.inner.num);
        put_attr(&mut payload, NFQA_CFG_CMD, &[NFQNL_CFG_CMD_UNBIND, 0, 0, 0]);
        let msg = Netlink::message((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG, NLM_F_REQUEST, 0, &payload);
        let _ = self.inner.nl.send(&msg);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        if self.thread.is_some() {
            self.close();
        }
    }
}

fn run(q: Arc<QueueInner>, stop: Arc<AtomicBool>, tx: Sender<Packet>) {
    let mut buf = vec![0u8; 0xffff + 4096];
    while !stop.load(Ordering::Relaxed) {
        let n = match q.nl.recv(&mut buf) {
            Ok(n) => n,
            Err(e) => match e.raw_os_error() {
                Some(libc::EAGAIN) | Some(libc::EINTR) => continue,
                Some(libc::ENOBUFS) => {
                    crate::warning!("queue {}: netlink buffer full, packets lost", q.num);
                    continue;
                }
                _ => {
                    crate::error!("queue {}: error receiving packets: {}", q.num, e);
                    break;
                }
            },
        };
        let mut off = 0;
        while off + NLMSG_HDRLEN <= n {
            let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            let typ = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
            if len < NLMSG_HDRLEN || off + len > n {
                break;
            }
            if typ == (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET {
                if let Some(p) = parse_packet_msg(&buf[off + NLMSG_HDRLEN..off + len], &q) {
                    if let Err(e) = tx.send(p) {
                        // Receivers gone: accept to avoid stalling traffic.
                        drop(e.into_inner());
                        return;
                    }
                }
            }
            off += align4(len);
        }
    }
    crate::debug!("queue {} reader exited", q.num);
}

/// Convenience: a channel holding as many packets as the kernel queue.
pub fn channel() -> (Sender<Packet>, Receiver<Packet>) {
    crossbeam_channel::bounded(DEFAULT_QUEUE_SIZE as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_roundtrip() {
        let mut b = Vec::new();
        put_attr(&mut b, NFQA_MARK, &7u32.to_be_bytes());
        put_attr(&mut b, NFQA_PAYLOAD, &[1, 2, 3]);
        put_attr(&mut b, NFQA_UID, &1000u32.to_be_bytes());
        let v: Vec<(u16, Vec<u8>)> = attrs(&b).map(|(t, d)| (t, d.to_vec())).collect();
        assert_eq!(v.len(), 3);
        assert_eq!(v[0], (NFQA_MARK, 7u32.to_be_bytes().to_vec()));
        assert_eq!(v[1], (NFQA_PAYLOAD, vec![1, 2, 3]));
        assert_eq!(be32(&v[2].1), Some(1000));
    }

    #[test]
    fn packet_header() {
        let mut b = vec![0u8; 4]; // nfgenmsg
        put_attr(&mut b, NFQA_PACKET_HDR, &[0, 0, 0, 9, 0x08, 0x00, HOOK_LOCAL_IN]);
        put_attr(&mut b, NFQA_PAYLOAD, &[1, 2, 3]);
        let p = parse_packet(&b).unwrap();
        assert_eq!((p.id, p.hook, p.data.as_slice()), (9, HOOK_LOCAL_IN, &[1u8, 2, 3][..]));
        let mut b = vec![0u8; 4];
        put_attr(&mut b, NFQA_PAYLOAD, &[1, 2, 3]);
        assert!(parse_packet(&b).is_none(), "no id: nothing to give a verdict on");
    }

    #[test]
    fn verdict_codes() {
        assert_eq!(Verdict::Drop.code(), 0);
        assert_eq!(Verdict::Accept.code(), 1);
        assert_eq!(Verdict::Queue(1).code(), 0x10003);
    }
}
