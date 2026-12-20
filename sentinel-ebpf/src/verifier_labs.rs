//! Deliberately verifier-rejected eBPF programs for learning how to read
//! Linux kernel BPF verifier logs.
//!
//! None of these programs are loaded during normal `sentinel` execution; they
//! are only submitted to `BPF_PROG_LOAD` when explicitly requested via
//! `sentinel --verifier-lab <case>`.

use core::ffi::c_void;
use core::ptr;

use aya_ebpf::{
    helpers::{bpf_ktime_get_ns, bpf_map_lookup_elem},
    macros::{map, tracepoint},
    maps::HashMap,
    programs::TracePointContext,
};

#[map]
static LAB_MAP: HashMap<u32, [u8; 8]> = HashMap::with_max_entries(16, 0);

/// Experiment 1: Dereference `PTR_TO_MAP_VALUE_OR_NULL` without a NULL check.
///
/// Expected verifier failure: `R0 invalid mem access 'map_value_or_null'`
#[tracepoint]
pub fn lab_null_deref(_ctx: TracePointContext) -> u32 {
    let key: u32 = 0;
    unsafe {
        let map_ptr = ptr::addr_of!(LAB_MAP) as *mut c_void;
        let key_ptr = ptr::addr_of!(key) as *const c_void;
        let val = bpf_map_lookup_elem(map_ptr, key_ptr) as *const u8;
        // BUG (intentional): no NULL check before dereferencing `val`!
        ptr::read_volatile(val) as u32
    }
}

/// Experiment 2: Out-of-bounds read into a map value using an unchecked runtime index.
///
/// Expected verifier failure: `invalid access to map value, value_size=8 ...`
#[tracepoint]
pub fn lab_oob_read(_ctx: TracePointContext) -> u32 {
    let key: u32 = 0;
    unsafe {
        let map_ptr = ptr::addr_of!(LAB_MAP) as *mut c_void;
        let key_ptr = ptr::addr_of!(key) as *const c_void;
        let val = bpf_map_lookup_elem(map_ptr, key_ptr) as *const u8;
        if val.is_null() {
            return 0;
        }
        // Runtime offset in [0, 255], while map value is only 8 bytes!
        // BUG (intentional): missing `if idx >= 8 { return 0; }` bounds check.
        let idx = (bpf_ktime_get_ns() & 0xff) as usize;
        ptr::read_volatile(val.add(idx)) as u32
    }
}

/// Experiment 3: Loop whose termination condition depends on external runtime input.
///
/// Expected verifier failure: `BPF program is too large` / `infinite loop detected` / `back-edge`
#[tracepoint]
pub fn lab_unbounded_loop(_ctx: TracePointContext) -> u32 {
    let mut acc: u64 = 0;
    // BUG (intentional): verifier cannot prove this loop terminates.
    let mut x = unsafe { bpf_ktime_get_ns() };
    while x != 0 {
        acc = acc.wrapping_add(x);
        x = unsafe { bpf_ktime_get_ns() };
    }
    acc as u32
}
