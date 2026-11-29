//! A reader of the kernel's type information (BTF, `/sys/kernel/btf/vmlinux`):
//! the probes read kernel structures whose layout depends on the kernel's
//! version and build options, so the offsets of the members they read are
//! looked up here when they are loaded (what libbpf's CO-RE relocations do).

use std::collections::HashMap;

pub const VMLINUX: &str = "/sys/kernel/btf/vmlinux";

const MAGIC: u16 = 0xeb9f;
const HEADER_LEN: usize = 24;

const KIND_INT: u32 = 1;
const KIND_PTR: u32 = 2;
const KIND_ARRAY: u32 = 3;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_ENUM: u32 = 6;
const KIND_FWD: u32 = 7;
const KIND_TYPEDEF: u32 = 8;
const KIND_VOLATILE: u32 = 9;
const KIND_CONST: u32 = 10;
const KIND_RESTRICT: u32 = 11;
const KIND_FUNC: u32 = 12;
const KIND_FUNC_PROTO: u32 = 13;
const KIND_VAR: u32 = 14;
const KIND_DATASEC: u32 = 15;
const KIND_FLOAT: u32 = 16;
const KIND_DECL_TAG: u32 = 17;
const KIND_TYPE_TAG: u32 = 18;
const KIND_ENUM64: u32 = 19;

#[derive(Debug, Clone, Copy)]
struct Type {
    name_off: u32,
    info: u32,
    /// The size of an int, struct, union or enum; the type a pointer,
    /// typedef or qualifier refers to.
    size_or_type: u32,
    /// Where the data that follows the type starts, in `Btf::types`.
    extra: usize,
}

impl Type {
    fn kind(&self) -> u32 {
        (self.info >> 24) & 0x1f
    }

    fn vlen(&self) -> usize {
        (self.info & 0xffff) as usize
    }

    /// Member offsets of a struct or union with this flag hold a bitfield
    /// size in their high byte.
    fn kind_flag(&self) -> bool {
        self.info >> 31 == 1
    }
}

/// Offset and size of a member, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    pub offset: u32,
    pub size: u32,
}

pub struct Btf {
    types_data: Vec<u8>,
    strings: Vec<u8>,
    /// By type id; id 0 is `void`.
    types: Vec<Type>,
    /// Struct and union ids by name.
    by_name: HashMap<String, Vec<u32>>,
}

fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

impl Btf {
    pub fn load(path: &str) -> Result<Btf, String> {
        let data = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        Btf::parse(&data).map_err(|e| format!("{path}: {e}"))
    }

    pub fn parse(data: &[u8]) -> Result<Btf, String> {
        let bad = || "malformed BTF".to_string();
        if u16_at(data, 0) != Some(MAGIC) {
            return Err("not BTF data of a little-endian kernel".into());
        }
        let hdr_len = u32_at(data, 4).ok_or_else(bad)? as usize;
        let section = |at: usize| -> Result<&[u8], String> {
            let off = u32_at(data, at).ok_or_else(bad)? as usize;
            let len = u32_at(data, at + 4).ok_or_else(bad)? as usize;
            let start = hdr_len.checked_add(off).ok_or_else(bad)?;
            data.get(start..start.checked_add(len).ok_or_else(bad)?).ok_or_else(bad)
        };
        if hdr_len < HEADER_LEN {
            return Err(bad());
        }
        let types_data = section(8)?.to_vec();
        let strings = section(16)?.to_vec();
        let mut btf = Btf {
            types_data,
            strings,
            types: vec![Type {
                name_off: 0,
                info: 0,
                size_or_type: 0,
                extra: 0,
            }],
            by_name: HashMap::new(),
        };
        let mut pos = 0;
        while pos < btf.types_data.len() {
            let b = &btf.types_data;
            let t = Type {
                name_off: u32_at(b, pos).ok_or_else(bad)?,
                info: u32_at(b, pos + 4).ok_or_else(bad)?,
                size_or_type: u32_at(b, pos + 8).ok_or_else(bad)?,
                extra: pos + 12,
            };
            let extra = match t.kind() {
                KIND_INT | KIND_VAR | KIND_DECL_TAG => 4,
                KIND_ARRAY => 12,
                KIND_STRUCT | KIND_UNION | KIND_DATASEC | KIND_ENUM64 => 12 * t.vlen(),
                KIND_ENUM | KIND_FUNC_PROTO => 8 * t.vlen(),
                KIND_PTR | KIND_FWD | KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_FUNC
                | KIND_FLOAT | KIND_TYPE_TAG => 0,
                k => return Err(format!("unknown BTF type kind {k}")),
            };
            pos = t.extra + extra;
            if pos > b.len() {
                return Err(bad());
            }
            if matches!(t.kind(), KIND_STRUCT | KIND_UNION) && t.name_off != 0 {
                let id = btf.types.len() as u32;
                let name = btf.name(t.name_off).to_string();
                btf.by_name.entry(name).or_default().push(id);
            }
            btf.types.push(t);
        }
        Ok(btf)
    }

    fn name(&self, off: u32) -> &str {
        let rest = self.strings.get(off as usize..).unwrap_or_default();
        let end = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
        std::str::from_utf8(&rest[..end]).unwrap_or("")
    }

    fn get(&self, id: u32) -> Option<&Type> {
        self.types.get(id as usize)
    }

    /// The type behind typedefs and qualifiers.
    fn resolve(&self, mut id: u32) -> Option<(u32, &Type)> {
        for _ in 0..32 {
            let t = self.get(id)?;
            match t.kind() {
                KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_TYPE_TAG => id = t.size_or_type,
                _ => return Some((id, t)),
            }
        }
        None
    }

    fn size(&self, id: u32) -> Option<u32> {
        let (_, t) = self.resolve(id)?;
        match t.kind() {
            KIND_INT | KIND_STRUCT | KIND_UNION | KIND_ENUM | KIND_ENUM64 | KIND_FLOAT => Some(t.size_or_type),
            KIND_PTR => Some(8),
            KIND_ARRAY => {
                let elem = u32_at(&self.types_data, t.extra)?;
                let n = u32_at(&self.types_data, t.extra + 8)?;
                self.size(elem)?.checked_mul(n)
            }
            _ => None,
        }
    }

    /// Bit offset and type of member `name` of struct or union `id`, also
    /// when it is in an anonymous struct or union member.
    fn member(&self, id: u32, name: &str) -> Option<(u32, u32)> {
        let (_, t) = self.resolve(id)?;
        if !matches!(t.kind(), KIND_STRUCT | KIND_UNION) {
            return None;
        }
        for i in 0..t.vlen() {
            let at = t.extra + 12 * i;
            let m_name = u32_at(&self.types_data, at)?;
            let m_type = u32_at(&self.types_data, at + 4)?;
            let mut m_off = u32_at(&self.types_data, at + 8)?;
            if t.kind_flag() {
                m_off &= 0xff_ffff;
            }
            if m_name == 0 || self.name(m_name).is_empty() {
                if let Some((off, ty)) = self.member(m_type, name) {
                    return Some((m_off + off, ty));
                }
            } else if self.name(m_name) == name {
                return Some((m_off, m_type));
            }
        }
        None
    }

    /// Offset and size of `path` (a member, a member of that member, ...)
    /// in the struct named `root`.
    pub fn field(&self, root: &str, path: &[&str]) -> Option<Field> {
        self.by_name.get(root)?.iter().find_map(|&id| {
            let (mut bits, mut ty) = (0, id);
            for name in path {
                let (off, t) = self.member(ty, name)?;
                bits += off;
                ty = t;
            }
            if bits % 8 != 0 {
                return None;
            }
            Some(Field {
                offset: bits / 8,
                size: self.size(ty)?,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds BTF data, one type at a time (ids from 1).
    #[derive(Default)]
    struct Builder {
        types: Vec<u8>,
        strings: Vec<u8>,
    }

    impl Builder {
        fn string(&mut self, s: &str) -> u32 {
            if self.strings.is_empty() {
                self.strings.push(0);
            }
            if s.is_empty() {
                return 0;
            }
            let off = self.strings.len() as u32;
            self.strings.extend_from_slice(s.as_bytes());
            self.strings.push(0);
            off
        }

        fn add(&mut self, name: &str, info: u32, size_or_type: u32, extra: &[u32]) {
            let name = self.string(name);
            for w in [name, info, size_or_type].iter().chain(extra) {
                self.types.extend_from_slice(&w.to_le_bytes());
            }
        }

        /// A struct or union of (name, type, bit offset) members.
        fn aggregate(&mut self, kind: u32, name: &str, size: u32, flag: bool, members: &[(&str, u32, u32)]) {
            let mut extra = Vec::new();
            for (n, ty, off) in members {
                extra.extend([self.string(n), *ty, *off]);
            }
            let info = kind << 24 | members.len() as u32 | (flag as u32) << 31;
            self.add(name, info, size, &extra);
        }

        fn build(mut self) -> Vec<u8> {
            self.string("");
            let mut b = Vec::new();
            b.extend_from_slice(&MAGIC.to_le_bytes());
            b.extend_from_slice(&[1, 0]);
            let (t, s) = (self.types.len() as u32, self.strings.len() as u32);
            for w in [HEADER_LEN as u32, 0, t, t, s] {
                b.extend_from_slice(&w.to_le_bytes());
            }
            b.extend_from_slice(&self.types);
            b.extend_from_slice(&self.strings);
            b
        }
    }

    #[test]
    fn members_in_anonymous_unions_and_typedefs() {
        let mut b = Builder::default();
        b.add("int", KIND_INT << 24, 4, &[32]); // 1
        b.aggregate(KIND_STRUCT, "", 8, false, &[("a", 1, 0), ("b", 1, 32)]); // 2
        b.aggregate(KIND_UNION, "", 8, false, &[("x", 1, 0), ("", 2, 0)]); // 3
                                                                           // offsets of a struct with kind_flag carry a bitfield size
        let members = [("pad", 1, 0), ("", 3, 64), ("c", 5, 128), ("bits", 1, 3 << 24 | 192)];
        b.aggregate(KIND_STRUCT, "outer", 32, true, &members); // 4
        b.add("t_inner", KIND_TYPEDEF << 24, 6, &[]); // 5
        b.aggregate(KIND_STRUCT, "inner", 8, false, &[("p", 7, 0)]); // 6
        b.add("", KIND_PTR << 24, 1, &[]); // 7
        let b = Btf::parse(&b.build()).unwrap();
        let f = |path: &[&str]| b.field("outer", path).map(|f| (f.offset, f.size));
        assert_eq!(f(&["pad"]), Some((0, 4)));
        assert_eq!(f(&["x"]), Some((8, 4)));
        assert_eq!(f(&["b"]), Some((12, 4)));
        assert_eq!(f(&["c"]), Some((16, 8)));
        assert_eq!(f(&["c", "p"]), Some((16, 8)));
        assert_eq!(f(&["bits"]), Some((24, 4)));
        assert_eq!(f(&["missing"]), None);
        assert_eq!(b.field("nothing", &["pad"]), None);
        assert!(Btf::parse(b"garbage").is_err());
        let mut unknown = Builder::default();
        unknown.add("", 99 << 24, 0, &[]);
        assert!(Btf::parse(&unknown.build()).is_err());
    }

    /// The kernel this runs on, when it has BTF: the members the probes
    /// read, at the offsets every kernel has had for years.
    #[test]
    fn this_kernel() {
        let Ok(b) = Btf::load(VMLINUX) else {
            eprintln!("no {VMLINUX}: skipped");
            return;
        };
        let f = |s, path: &[&str]| b.field(s, path).map(|f| (f.offset, f.size));
        assert_eq!(f("sock_common", &["skc_daddr"]), Some((0, 4)));
        assert_eq!(f("sock_common", &["skc_rcv_saddr"]), Some((4, 4)));
        assert_eq!(f("sock_common", &["skc_dport"]), Some((12, 2)));
        assert_eq!(f("sock_common", &["skc_num"]), Some((14, 2)));
        assert_eq!(f("sock_common", &["skc_family"]), Some((16, 2)));
        assert_eq!(f("sock_common", &["skc_v6_daddr"]).map(|f| f.1), Some(16));
        assert_eq!(f("sock", &["__sk_common"]).map(|f| f.0), Some(0));
        assert_eq!(f("msghdr", &["msg_name"]), Some((0, 8)));
        assert_eq!(f("sock_common", &["skc_net", "net"]).map(|f| f.1), Some(8));
        assert_eq!(f("net", &["ns", "inum"]).map(|f| f.1), Some(4));
    }
}
