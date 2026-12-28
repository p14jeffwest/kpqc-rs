//! Valgrind client requests (x86, `x86_64` and aarch64), for the constant-time check: secret bytes are
//! marked as undefined, and memcheck reports every branch and address that depends on them.
//! Outside Valgrind the instruction sequence does nothing.

use std::arch::asm;

/// `VALGRIND_DO_CLIENT_REQUEST_EXPR` of valgrind.h
fn request(args: [usize; 6]) -> usize {
    let mut r = 0usize;
    // SAFETY: rotations by 128 (64) bits in total and an exchange of a register with itself
    unsafe {
        #[cfg(target_arch = "x86_64")]
        asm!("rol rdi, 3", "rol rdi, 13", "rol rdi, 61", "rol rdi, 51", "xchg rbx, rbx",
             in("rax") args.as_ptr(), inout("rdx") r);
        #[cfg(target_arch = "x86")]
        asm!("rol edi, 3", "rol edi, 13", "rol edi, 29", "rol edi, 19", "xchg ebx, ebx",
             in("eax") args.as_ptr(), inout("edx") r);
        #[cfg(target_arch = "aarch64")]
        asm!("ror x12, x12, #3", "ror x12, x12, #13", "ror x12, x12, #51", "ror x12, x12, #61", "orr x10, x10, x10",
             in("x4") args.as_ptr(), inout("x3") r);
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = (args, &mut r);
        unimplemented!("Valgrind requests for this architecture");
    }
    r
}

const MEMCHECK: usize = ((b'M' as usize) << 24) | ((b'C' as usize) << 16);

pub fn running() -> bool {
    request([0x1001, 0, 0, 0, 0, 0]) != 0
}
/// `VALGRIND_MAKE_MEM_UNDEFINED`
pub fn secret(b: &[u8]) {
    request([MEMCHECK + 1, b.as_ptr() as usize, b.len(), 0, 0, 0]);
}
/// `VALGRIND_MAKE_MEM_DEFINED`
pub fn public(b: &[u8]) {
    request([MEMCHECK + 2, b.as_ptr() as usize, b.len(), 0, 0, 0]);
}
/// `VALGRIND_GET_VBITS`: true if at least one bit is undefined. Causes no report. Shows that the
/// secret really went through a function, whatever the optimizer did to the calls around it.
pub fn depends_on_secret(b: &[u8]) -> bool {
    let mut v = vec![0u8; b.len()];
    let r = request([MEMCHECK + 8, b.as_ptr() as usize, v.as_mut_ptr() as usize, b.len(), 0, 0]);
    r == 1 && std::hint::black_box(&v).iter().any(|&x| x != 0)
}
/// Errors reported so far (`VALGRIND_COUNT_ERRORS`)
pub fn errors() -> usize {
    request([0x1201, 0, 0, 0, 0, 0])
}

/// The check can find something: a branch and an address that depend on a secret byte. Returns
/// the reports of each.
pub fn self_test() -> [usize; 2] {
    let b = vec![1u8, 2, 3, 4];
    secret(&b);
    let n0 = errors();
    if std::hint::black_box(&b)[0] == 7 {
        println!("cannot happen");
    }
    let n1 = errors();
    let table = std::hint::black_box([5u8; 256]);
    std::hint::black_box(table[std::hint::black_box(&b)[1] as usize]);
    let n2 = errors();
    public(&b);
    [n1 - n0, n2 - n1]
}
