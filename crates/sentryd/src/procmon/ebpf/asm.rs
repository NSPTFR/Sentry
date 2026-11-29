//! A small assembler of eBPF instructions, with labels for the jumps: the
//! probes are made here, so building the daemon needs no compiler for
//! the BPF target.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reg(u8);

pub const R0: Reg = Reg(0);
pub const R1: Reg = Reg(1);
pub const R2: Reg = Reg(2);
pub const R3: Reg = Reg(3);
pub const R4: Reg = Reg(4);
pub const R6: Reg = Reg(6);
pub const R7: Reg = Reg(7);
pub const R8: Reg = Reg(8);
/// The frame pointer (read only).
pub const R10: Reg = Reg(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Size {
    B,
    H,
    W,
    DW,
}

impl Size {
    fn bits(self) -> u8 {
        match self {
            Size::W => 0x00,
            Size::H => 0x08,
            Size::B => 0x10,
            Size::DW => 0x18,
        }
    }
}

/// Instruction classes.
const LD: u8 = 0x00;
const LDX: u8 = 0x01;
const ST: u8 = 0x02;
const STX: u8 = 0x03;
const ALU: u8 = 0x04;
const JMP: u8 = 0x05;
const ALU64: u8 = 0x07;
/// Modes of the loads and stores.
const IMM: u8 = 0x00;
const MEM: u8 = 0x60;
/// Operand sources.
const K: u8 = 0x00;
const X: u8 = 0x08;
/// ALU operations.
const ADD: u8 = 0x00;
const RSH: u8 = 0x70;
const MOV: u8 = 0xb0;
/// Jump operations.
const JA: u8 = 0x00;
const JEQ: u8 = 0x10;
const JNE: u8 = 0x50;
const CALL: u8 = 0x80;
const EXIT: u8 = 0x90;
/// `src_reg` of a 64-bit immediate load that is a map's file descriptor.
const PSEUDO_MAP_FD: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insn {
    pub code: u8,
    pub dst: u8,
    pub src: u8,
    pub off: i16,
    pub imm: i32,
}

impl Insn {
    fn new(code: u8, dst: Reg, src: Reg, off: i16, imm: i32) -> Insn {
        Insn {
            code,
            dst: dst.0,
            src: src.0,
            off,
            imm,
        }
    }

    /// `struct bpf_insn` of a little-endian machine (the registers share a
    /// byte, the destination in the low bits).
    pub fn encode(&self) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[0] = self.code;
        b[1] = (self.src << 4) | (self.dst & 0x0f);
        b[2..4].copy_from_slice(&self.off.to_le_bytes());
        b[4..8].copy_from_slice(&self.imm.to_le_bytes());
        b
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Label(usize);

#[derive(Default)]
pub struct Asm {
    insns: Vec<Insn>,
    /// Instruction index of each label, once bound.
    labels: Vec<Option<usize>>,
    /// (index of a jump, its target)
    jumps: Vec<(usize, Label)>,
}

impl Asm {
    pub fn label(&mut self) -> Label {
        self.labels.push(None);
        Label(self.labels.len() - 1)
    }

    /// The next instruction is the target of `l`.
    pub fn bind(&mut self, l: Label) {
        self.labels[l.0] = Some(self.insns.len());
    }

    fn push(&mut self, i: Insn) {
        self.insns.push(i);
    }

    /// dst = imm (64 bits, sign-extended)
    pub fn mov(&mut self, dst: Reg, imm: i32) {
        self.push(Insn::new(ALU64 | MOV | K, dst, R0, 0, imm));
    }

    /// dst = imm (32 bits, zero-extended)
    pub fn mov32(&mut self, dst: Reg, imm: u32) {
        self.push(Insn::new(ALU | MOV | K, dst, R0, 0, imm as i32));
    }

    /// dst = src
    pub fn mov_reg(&mut self, dst: Reg, src: Reg) {
        self.push(Insn::new(ALU64 | MOV | X, dst, src, 0, 0));
    }

    /// dst += imm
    pub fn add(&mut self, dst: Reg, imm: i32) {
        self.push(Insn::new(ALU64 | ADD | K, dst, R0, 0, imm));
    }

    /// dst >>= imm
    pub fn rsh(&mut self, dst: Reg, imm: i32) {
        self.push(Insn::new(ALU64 | RSH | K, dst, R0, 0, imm));
    }

    /// dst = *(size *)(src + off)
    pub fn ldx(&mut self, size: Size, dst: Reg, src: Reg, off: i16) {
        self.push(Insn::new(LDX | MEM | size.bits(), dst, src, off, 0));
    }

    /// *(size *)(dst + off) = src
    pub fn stx(&mut self, size: Size, dst: Reg, off: i16, src: Reg) {
        self.push(Insn::new(STX | MEM | size.bits(), dst, src, off, 0));
    }

    /// *(size *)(dst + off) = imm
    pub fn st(&mut self, size: Size, dst: Reg, off: i16, imm: i32) {
        self.push(Insn::new(ST | MEM | size.bits(), dst, R0, off, imm));
    }

    /// dst = the map of file descriptor `fd` (two instruction slots)
    pub fn ld_map_fd(&mut self, dst: Reg, fd: i32) {
        self.push(Insn::new(LD | IMM | Size::DW.bits(), dst, Reg(PSEUDO_MAP_FD), 0, fd));
        self.push(Insn::new(0, R0, R0, 0, 0));
    }

    pub fn call(&mut self, helper: i32) {
        self.push(Insn::new(JMP | CALL, R0, R0, 0, helper));
    }

    pub fn exit(&mut self) {
        self.push(Insn::new(JMP | EXIT, R0, R0, 0, 0));
    }

    fn jump(&mut self, code: u8, dst: Reg, src: Reg, imm: i32, to: Label) {
        self.jumps.push((self.insns.len(), to));
        self.push(Insn::new(code, dst, src, 0, imm));
    }

    pub fn ja(&mut self, to: Label) {
        self.jump(JMP | JA, R0, R0, 0, to);
    }

    /// if dst == imm goto to (imm sign-extended to 64 bits)
    pub fn jeq(&mut self, dst: Reg, imm: i32, to: Label) {
        self.jump(JMP | JEQ | K, dst, R0, imm, to);
    }

    /// if dst != imm goto to (imm sign-extended to 64 bits)
    pub fn jne(&mut self, dst: Reg, imm: i32, to: Label) {
        self.jump(JMP | JNE | K, dst, R0, imm, to);
    }

    /// if dst != src goto to
    pub fn jne_reg(&mut self, dst: Reg, src: Reg, to: Label) {
        self.jump(JMP | JNE | X, dst, src, 0, to);
    }

    /// The program, its jumps resolved.
    pub fn finish(mut self) -> Result<Vec<Insn>, String> {
        for (at, to) in std::mem::take(&mut self.jumps) {
            let target = self.labels[to.0].ok_or_else(|| format!("label {} is not bound", to.0))?;
            let off = target as i64 - at as i64 - 1;
            self.insns[at].off = i16::try_from(off).map_err(|_| format!("jump too far ({off})"))?;
        }
        Ok(self.insns)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodings() {
        let mut a = Asm::default();
        let end = a.label();
        a.ldx(Size::DW, R6, R1, 112); // r6 = *(u64 *)(r1 + 112)
        a.jeq(R6, 0, end); // if r6 == 0 goto end
        a.st(Size::DW, R10, -8, 0); // *(u64 *)(r10 - 8) = 0
        a.stx(Size::W, R10, -16, R0); // *(u32 *)(r10 - 16) = r0
        a.ld_map_fd(R1, 7);
        a.mov32(R2, 0xffff_0000);
        a.jne_reg(R1, R2, end);
        a.call(14);
        a.rsh(R0, 32);
        a.bind(end);
        a.mov(R0, 0);
        a.exit();
        let code: Vec<[u8; 8]> = a.finish().unwrap().iter().map(Insn::encode).collect();
        // struct bpf_insn: code, src_reg:4 dst_reg:4 (LE), off, imm
        assert_eq!(
            code,
            [
                [0x79, 0x16, 0x70, 0, 0, 0, 0, 0],
                [0x15, 0x06, 0x08, 0, 0, 0, 0, 0],
                [0x7a, 0x0a, 0xf8, 0xff, 0, 0, 0, 0],
                [0x63, 0x0a, 0xf0, 0xff, 0, 0, 0, 0],
                [0x18, 0x11, 0, 0, 7, 0, 0, 0],
                [0, 0, 0, 0, 0, 0, 0, 0],
                [0xb4, 0x02, 0, 0, 0, 0, 0xff, 0xff],
                [0x5d, 0x21, 0x02, 0, 0, 0, 0, 0],
                [0x85, 0, 0, 0, 14, 0, 0, 0],
                [0x77, 0, 0, 0, 32, 0, 0, 0],
                [0xb7, 0, 0, 0, 0, 0, 0, 0],
                [0x95, 0, 0, 0, 0, 0, 0, 0],
            ]
        );
    }

    #[test]
    fn unbound_label() {
        let mut a = Asm::default();
        let l = a.label();
        a.ja(l);
        assert!(a.finish().is_err());
    }
}
