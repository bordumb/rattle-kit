//! Minimal foreign Rust helper linked into `policy_core_ffi` to exercise
//! Rattle's `_conditional_binary` / `.verdict.axioms` / `foreign_stack` seam.

#[no_mangle]
pub extern "C" fn rattle_ffi_xor_fold(a: u64, b: u64) -> u64 {
    a ^ b
}
