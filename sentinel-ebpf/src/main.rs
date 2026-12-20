#![no_std]
#![no_main]

mod verifier_labs;

use aya_ebpf::{
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
        bpf_get_current_uid_gid, bpf_ktime_get_ns,
    },
    macros::{cgroup_sock_addr, map, tracepoint},
    maps::{HashMap, PerCpuArray, RingBuf},
    programs::{SockAddrContext, TracePointContext},
};
use sentinel_common::{
    AF_INET, AF_INET6, COUNTER_CONNECT_EVENTS_DROPPED, COUNTER_CONNECT4_TOTAL,
    COUNTER_CONNECT6_TOTAL, COUNTER_EVENTS_DROPPED, COUNTER_EXEC_TOTAL, COUNTER_EXIT_TOTAL,
    COUNTER_FORK_TOTAL, COUNTER_MAP_ENTRIES, ConnectionEvent, DEFAULT_RINGBUF_BYTES,
    PROCESS_EVENT_EXEC, PROCESS_EVENT_EXIT, PROCESS_EVENT_FORK, PROCESS_TABLE_MAX_ENTRIES,
    ProcessEvent, ProcessInfo, SCHED_FORK_CHILD_PID_OFFSET, SCHED_FORK_PARENT_PID_OFFSET,
    TASK_COMM_LEN,
};

/// Per-CPU counters for process/connect hooks and ring-buffer drops.
#[map]
static COUNTERS: PerCpuArray<u64> = PerCpuArray::with_max_entries(COUNTER_MAP_ENTRIES, 0);

/// Active process identity & hierarchy table keyed by TGID (userspace PID).
///
/// Populated on `sched_process_fork` and `sched_process_exec`, and removed when
/// the thread-group leader exits on `sched_process_exit`.
#[map]
static PROCESS_TABLE: HashMap<u32, ProcessInfo> =
    HashMap::with_max_entries(PROCESS_TABLE_MAX_ENTRIES, 0);

/// Asynchronous telemetry ring buffer for `ProcessEvent` (fork / exec / exit).
#[map]
static PROCESS_EVENTS: RingBuf = RingBuf::with_byte_size(DEFAULT_RINGBUF_BYTES, 0);

/// Asynchronous telemetry ring buffer for `ConnectionEvent`.
#[map]
static CONNECT_EVENTS: RingBuf = RingBuf::with_byte_size(DEFAULT_RINGBUF_BYTES, 0);

#[inline(always)]
fn increment_counter(index: u32) {
    if let Some(count) = COUNTERS.get_ptr_mut(index) {
        // SAFETY: `PerCpuArray` provides a CPU-local slot, and eBPF execution
        // does not migrate across CPUs, so incrementing has zero cross-CPU races.
        unsafe {
            *count += 1;
        }
    }
}

#[inline(always)]
fn emit_process_event(
    kind: u8,
    timestamp_ns: u64,
    cgroup_id: u64,
    pid: u32,
    ppid: u32,
    tid: u32,
    comm: [u8; TASK_COMM_LEN],
) {
    if let Some(mut entry) = PROCESS_EVENTS.reserve::<ProcessEvent>(0) {
        unsafe {
            let ptr = entry.as_mut_ptr();
            (*ptr).timestamp_ns = timestamp_ns;
            (*ptr).cgroup_id = cgroup_id;
            (*ptr).pid = pid;
            (*ptr).ppid = ppid;
            (*ptr).tid = tid;
            (*ptr).kind = kind;
            (*ptr).reserved = [0u8; 3];
            (*ptr).comm = comm;
        }
        entry.submit(0);
    } else {
        increment_counter(COUNTER_EVENTS_DROPPED);
    }
}

#[tracepoint]
pub fn sched_process_fork(ctx: TracePointContext) -> u32 {
    increment_counter(COUNTER_FORK_TOTAL);

    let parent_pid = unsafe { ctx.read_at::<i32>(SCHED_FORK_PARENT_PID_OFFSET).unwrap_or(0) } as u32;
    let child_pid = unsafe { ctx.read_at::<i32>(SCHED_FORK_CHILD_PID_OFFSET).unwrap_or(0) } as u32;
    if child_pid == 0 {
        return 0;
    }

    let timestamp_ns = unsafe { bpf_ktime_get_ns() };
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    let uid = bpf_get_current_uid_gid() as u32;
    let comm = bpf_get_current_comm().unwrap_or([0u8; TASK_COMM_LEN]);

    let child_info = ProcessInfo {
        start_timestamp_ns: timestamp_ns,
        cgroup_id,
        pid: child_pid,
        ppid: parent_pid,
        uid,
        reserved: 0,
        comm,
    };
    let _ = PROCESS_TABLE.insert(&child_pid, &child_info, 0);

    emit_process_event(
        PROCESS_EVENT_FORK,
        timestamp_ns,
        cgroup_id,
        child_pid,
        parent_pid,
        child_pid,
        comm,
    );

    0
}

#[tracepoint]
pub fn sched_process_exec(_ctx: TracePointContext) -> u32 {
    increment_counter(COUNTER_EXEC_TOTAL);

    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;
    let uid = bpf_get_current_uid_gid() as u32;
    let timestamp_ns = unsafe { bpf_ktime_get_ns() };
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    let comm = bpf_get_current_comm().unwrap_or([0u8; TASK_COMM_LEN]);

    // Preserve parent PID recorded at fork time if available.
    let ppid = match unsafe { PROCESS_TABLE.get(&pid) } {
        Some(existing) => existing.ppid,
        None => 0,
    };

    let info = ProcessInfo {
        start_timestamp_ns: timestamp_ns,
        cgroup_id,
        pid,
        ppid,
        uid,
        reserved: 0,
        comm,
    };
    let _ = PROCESS_TABLE.insert(&pid, &info, 0);

    emit_process_event(
        PROCESS_EVENT_EXEC,
        timestamp_ns,
        cgroup_id,
        pid,
        ppid,
        tid,
        comm,
    );

    0
}

#[tracepoint]
pub fn sched_process_exit(_ctx: TracePointContext) -> u32 {
    increment_counter(COUNTER_EXIT_TOTAL);

    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;

    // Only emit exit / clean up PROCESS_TABLE when the thread-group leader exits.
    if pid == tid {
        let timestamp_ns = unsafe { bpf_ktime_get_ns() };
        let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
        let comm = bpf_get_current_comm().unwrap_or([0u8; TASK_COMM_LEN]);
        let ppid = match unsafe { PROCESS_TABLE.get(&pid) } {
            Some(existing) => existing.ppid,
            None => 0,
        };
        let _ = PROCESS_TABLE.remove(&pid);

        emit_process_event(
            PROCESS_EVENT_EXIT,
            timestamp_ns,
            cgroup_id,
            pid,
            ppid,
            tid,
            comm,
        );
    }

    0
}

/// IPv4 outbound connection observability hook (`BPF_PROG_TYPE_CGROUP_SOCK_ADDR`).
///
/// Always returns `1` (ALLOW) in observability mode regardless of ring-buffer state.
#[cgroup_sock_addr(connect4)]
pub fn cgroup_connect4(ctx: SockAddrContext) -> i32 {
    increment_counter(COUNTER_CONNECT4_TOTAL);

    let (dst_ip4, dst_port_be, protocol) = unsafe {
        let sa = &*ctx.sock_addr;
        (sa.user_ip4, sa.user_port as u16, sa.protocol as u8)
    };

    emit_connect_event(AF_INET, [dst_ip4, 0, 0, 0], dst_port_be, protocol);
    1
}

/// IPv6 outbound connection observability hook (`BPF_PROG_TYPE_CGROUP_SOCK_ADDR`).
///
/// Always returns `1` (ALLOW) in observability mode regardless of ring-buffer state.
#[cgroup_sock_addr(connect6)]
pub fn cgroup_connect6(ctx: SockAddrContext) -> i32 {
    increment_counter(COUNTER_CONNECT6_TOTAL);

    // Read each 32-bit `user_ip6` word explicitly so LLVM emits 4-byte aligned
    // context loads accepted by the BPF verifier for `struct bpf_sock_addr`.
    let (dst_ip6, dst_port_be, protocol) = unsafe {
        let sa = &*ctx.sock_addr;
        let ip6 = [
            core::ptr::read_volatile(&raw const sa.user_ip6[0]),
            core::ptr::read_volatile(&raw const sa.user_ip6[1]),
            core::ptr::read_volatile(&raw const sa.user_ip6[2]),
            core::ptr::read_volatile(&raw const sa.user_ip6[3]),
        ];
        (ip6, sa.user_port as u16, sa.protocol as u8)
    };

    emit_connect_event(AF_INET6, dst_ip6, dst_port_be, protocol);
    1
}

#[inline(always)]
fn emit_connect_event(family: u8, dst_ip: [u32; 4], dst_port_be: u16, protocol: u8) {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;
    let uid = bpf_get_current_uid_gid() as u32;
    let timestamp_ns = unsafe { bpf_ktime_get_ns() };
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    let comm = bpf_get_current_comm().unwrap_or([0u8; TASK_COMM_LEN]);

    let (exec_timestamp_ns, ppid) = match unsafe { PROCESS_TABLE.get(&pid) } {
        Some(proc_info) => (proc_info.start_timestamp_ns, proc_info.ppid),
        None => (0, 0),
    };

    if let Some(mut entry) = CONNECT_EVENTS.reserve::<ConnectionEvent>(0) {
        unsafe {
            let ptr = entry.as_mut_ptr();
            (*ptr).timestamp_ns = timestamp_ns;
            (*ptr).cgroup_id = cgroup_id;
            (*ptr).exec_timestamp_ns = exec_timestamp_ns;
            (*ptr).pid = pid;
            (*ptr).ppid = ppid;
            (*ptr).tid = tid;
            (*ptr).uid = uid;
            (*ptr).dst_ip = dst_ip;
            (*ptr).dst_port_be = dst_port_be;
            (*ptr).family = family;
            (*ptr).protocol = protocol;
            (*ptr).reserved = 0;
            (*ptr).comm = comm;
        }
        entry.submit(0);
    } else {
        increment_counter(COUNTER_CONNECT_EVENTS_DROPPED);
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
