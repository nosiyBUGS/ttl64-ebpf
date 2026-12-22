#!/usr/bin/env python3
import struct
import sys

# Minimal eBPF ELF generator for a tc egress classifier that rewrites
# IPv4 TTL and IPv6 hop limit to 64 on raw-IP interfaces (ccmni*).
# For IPv4 it also updates the IPv4 header checksum incrementally.

BPF_ALU64 = 0x07
BPF_JMP = 0x05
BPF_LDX = 0x01
BPF_ST = 0x02
BPF_MOV = 0xb0
BPF_ADD = 0x00
BPF_AND = 0x50
BPF_OR = 0x40
BPF_RSH = 0x70
BPF_MEM = 0x60
BPF_B = 0x10
BPF_H = 0x08
BPF_K = 0x00
BPF_X = 0x08
BPF_JEQ = 0x10
BPF_JA = 0x00
BPF_CALL = 0x80
BPF_EXIT = 0x90

R0, R1, R2, R3, R4, R5, R6, R7, R8, R9, R10 = range(11)


def insn(code, dst=0, src=0, off=0, imm=0):
    return struct.pack('<BBhi', code, (src << 4) | dst, off, imm)


def mov64_reg(dst, src):
    return insn(BPF_ALU64 | BPF_MOV | BPF_X, dst=dst, src=src)


def mov64_imm(dst, imm):
    return insn(BPF_ALU64 | BPF_MOV | BPF_K, dst=dst, imm=imm)


def add64_imm(dst, imm):
    return insn(BPF_ALU64 | BPF_ADD | BPF_K, dst=dst, imm=imm)


def and64_imm(dst, imm):
    return insn(BPF_ALU64 | BPF_AND | BPF_K, dst=dst, imm=imm)


def or64_imm(dst, imm):
    return insn(BPF_ALU64 | BPF_OR | BPF_K, dst=dst, imm=imm)


def rsh64_imm(dst, imm):
    return insn(BPF_ALU64 | BPF_RSH | BPF_K, dst=dst, imm=imm)


def st_b(dst, off, imm):
    return insn(BPF_ST | BPF_MEM | BPF_B, dst=dst, off=off, imm=imm)


def st_h(dst, off, imm):
    return insn(BPF_ST | BPF_MEM | BPF_H, dst=dst, off=off, imm=imm)


def ldx_b(dst, src, off):
    return insn(BPF_LDX | BPF_MEM | BPF_B, dst=dst, src=src, off=off)


def ldx_h(dst, src, off):
    return insn(BPF_LDX | BPF_MEM | BPF_H, dst=dst, src=src, off=off)


def call(imm):
    return insn(BPF_JMP | BPF_CALL | BPF_K, imm=imm)


def exit_insn():
    return insn(BPF_JMP | BPF_EXIT | BPF_K)


def build_program():
    prog = []  # list of (raw_insn_bytes, fixup_or_None)
    labels = {}

    def emit(raw, fix=None):
        prog.append((raw, fix))

    def label(name):
        labels[name] = len(prog)

    # r6 = ctx
    emit(mov64_reg(R6, R1))
    # stack[-1] = 0
    emit(st_b(R10, -1, 0))
    # bpf_skb_load_bytes(ctx, 0, &stack[-1], 1, 0)  helper 26
    emit(mov64_reg(R1, R6))
    emit(mov64_imm(R2, 0))
    emit(mov64_reg(R3, R10))
    emit(add64_imm(R3, -1))
    emit(mov64_imm(R4, 1))
    emit(mov64_imm(R5, 0))
    emit(call(26))
    # r7 = stack[-1] (first byte: version/IHL)
    emit(ldx_b(R7, R10, -1))
    emit(rsh64_imm(R7, 4))
    # stack[-1] = 64 for both IPv4 TTL and IPv6 hop limit
    emit(st_b(R10, -1, 64))
    # if version == 4 goto ipv4
    emit(None, ('jeq', 'ipv4', 4))
    # if version == 6 goto ipv6
    emit(None, ('jeq', 'ipv6', 6))
    # else exit
    emit(None, ('ja', 'exit'))

    label('ipv4')
    # initialize 2 bytes of stack for load_bytes
    emit(st_h(R10, -2, 0))
    # bpf_skb_load_bytes(ctx, 8, &stack[-2], 2, 0)  helper 26
    emit(mov64_reg(R1, R6))
    emit(mov64_imm(R2, 8))
    emit(mov64_reg(R3, R10))
    emit(add64_imm(R3, -2))
    emit(mov64_imm(R4, 2))
    emit(mov64_imm(R5, 0))
    emit(call(26))
    # r7 = old 16-bit word at offset 8 (TTL + protocol, native LE numeric)
    emit(ldx_h(R7, R10, -2))
    # r8 = (old_word & 0xff00) | 64
    emit(mov64_reg(R8, R7))
    emit(and64_imm(R8, 0xff00))
    emit(or64_imm(R8, 64))
    # If TTL is already 64, r8 == r7; skip store and checksum update.
    emit(None, ('jeq_reg', 'exit', R8))
    # stack[-1] = 64
    emit(st_b(R10, -1, 64))
    # bpf_skb_store_bytes(ctx, 8, &stack[-1], 1, 0)  helper 9
    emit(mov64_reg(R1, R6))
    emit(mov64_imm(R2, 8))
    emit(mov64_reg(R3, R10))
    emit(add64_imm(R3, -1))
    emit(mov64_imm(R4, 1))
    emit(mov64_imm(R5, 0))
    emit(call(9))
    # bpf_l3_csum_replace(ctx, 10, old_word, new_word, 2)  helper 10
    emit(mov64_reg(R1, R6))
    emit(mov64_imm(R2, 10))
    emit(mov64_reg(R3, R7))
    emit(mov64_reg(R4, R8))
    emit(mov64_imm(R5, 2))
    emit(call(10))
    emit(None, ('ja', 'exit'))

    label('ipv6')
    # Load old Hop Limit byte at offset 7; skip write if already 64.
    emit(st_h(R10, -2, 0))
    # bpf_skb_load_bytes(ctx, 7, &stack[-2], 1, 0)  helper 26
    emit(mov64_reg(R1, R6))
    emit(mov64_imm(R2, 7))
    emit(mov64_reg(R3, R10))
    emit(add64_imm(R3, -2))
    emit(mov64_imm(R4, 1))
    emit(mov64_imm(R5, 0))
    emit(call(26))
    emit(ldx_b(R7, R10, -2))
    emit(None, ('jeq', 'exit', 64))
    # bpf_skb_store_bytes(ctx, 7, &stack[-1], 1, 0)  helper 9
    emit(mov64_reg(R1, R6))
    emit(mov64_imm(R2, 7))
    emit(mov64_reg(R3, R10))
    emit(add64_imm(R3, -1))
    emit(mov64_imm(R4, 1))
    emit(mov64_imm(R5, 0))
    emit(call(9))
    # fall through to exit

    label('exit')
    emit(mov64_imm(R0, 0))  # TC_ACT_OK
    emit(exit_insn())

    out = bytearray()
    for idx, (raw, fix) in enumerate(prog):
        if fix is None:
            out += raw
        else:
            kind = fix[0]
            if kind == 'jeq':
                _, target, imm = fix
                raw = insn(BPF_JMP | BPF_JEQ | BPF_K, dst=R7, off=0, imm=imm)
            elif kind == 'jeq_reg':
                _, target, src = fix
                raw = insn(BPF_JMP | BPF_JEQ | BPF_X, dst=R7, src=src, off=0)
            elif kind == 'ja':
                _, target = fix
                raw = insn(BPF_JMP | BPF_JA | BPF_K, off=0)
            else:
                raise ValueError(kind)
            off = labels[target] - (idx + 1)
            raw = raw[:2] + struct.pack('<h', off) + raw[4:]
            out += raw
    return bytes(out), labels


def align(n, a):
    return (n + a - 1) // a * a


def build_elf(insns):
    # Sections: 0 NULL, 1 classifier, 2 license, 3 .strtab, 4 .symtab, 5 .shstrtab
    shstr = b'\0.shstrtab\0.strtab\0.symtab\0classifier\0license\0'
    shstr_off = {}
    pos = 1
    for name in ['.shstrtab', '.strtab', '.symtab', 'classifier', 'license']:
        shstr_off[name] = pos
        pos += len(name.encode()) + 1

    strtab = b'\0classifier\0'
    sym_name_off = 1

    ehsize = 64
    data = bytearray()
    data += b'\0' * ehsize

    def add_section(data_bytes, align_to):
        nonlocal data
        data += b'\0' * (align(len(data), align_to) - len(data))
        off = len(data)
        data += data_bytes
        return off

    off_classifier = add_section(insns, 8)
    off_license = add_section(b'GPL\0', 1)
    off_strtab = add_section(strtab, 1)
    symtab = bytearray()
    symtab += struct.pack('<IBBHQQ', 0, 0, 0, 0, 0, 0)
    symtab += struct.pack('<IBBHQQ', sym_name_off, 0x12, 0, 1, 0, len(insns))
    off_symtab = add_section(bytes(symtab), 8)
    off_shstr = add_section(shstr, 1)
    data += b'\0' * (align(len(data), 8) - len(data))
    shoff = len(data)
    shdrs = []

    def shdr(name, typ, flags, addr, off, size, link, info, alignv, entsize):
        return struct.pack('<IIQQQQIIQQ', name, typ, flags, addr, off, size, link, info, alignv, entsize)

    shdrs.append(b'\0' * 64)
    shdrs.append(shdr(shstr_off['classifier'], 1, 0x6, 0, off_classifier, len(insns), 0, 0, 8, 0))
    shdrs.append(shdr(shstr_off['license'], 1, 0x2, 0, off_license, 4, 0, 0, 1, 0))
    shdrs.append(shdr(shstr_off['.strtab'], 3, 0, 0, off_strtab, len(strtab), 0, 0, 1, 0))
    shdrs.append(shdr(shstr_off['.symtab'], 2, 0, 0, off_symtab, len(symtab), 3, 1, 8, 24))
    shdrs.append(shdr(shstr_off['.shstrtab'], 3, 0, 0, off_shstr, len(shstr), 0, 0, 1, 0))
    for s in shdrs:
        data += s
    e_ident = b'\x7fELF' + bytes([2, 1, 1, 0]) + b'\0' * 8
    ehdr = struct.pack('<16sHHIQQQIHHHHHH',
        e_ident, 1, 247, 1, 0, 0, shoff, 0, ehsize, 0, 0, 64, len(shdrs), 5)
    data[0:64] = ehdr
    return bytes(data)


if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else 'ttl64.o'
    insns, labels = build_program()
    print('instructions:', len(insns) // 8, 'labels:', labels)
    elf = build_elf(insns)
    with open(out, 'wb') as f:
        f.write(elf)
    print('wrote', out, len(elf), 'bytes')
    if len(sys.argv) > 2 and sys.argv[2] == '--c':
        for i in range(0, len(insns), 8):
            code, regs, off, imm = struct.unpack('<BBhi', insns[i:i+8])
            print('    {0x%02x, 0x%02x, %d, %d},' % (code, regs, off, imm))
