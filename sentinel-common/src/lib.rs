#![no_std]

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Maximum length of a Linux task `comm` name (including trailing NUL byte).
pub const TASK_COMM_LEN: usize = 16;

/// Address family constants matching Linux UAPI (`<linux/socket.h>`).
pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;

/// IP protocol constants matching Linux UAPI (`<linux/in.h>`).
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

/// Process lifecycle event kinds emitted in `ProcessEvent.kind`.
pub const PROCESS_EVENT_EXEC: u8 = 1;
pub const PROCESS_EVENT_FORK: u8 = 2;
pub const PROCESS_EVENT_EXIT: u8 = 3;

/// Expected tracepoint field offsets in `sched:sched_process_fork` on Linux >= 6.13
/// (where `parent_comm` and `child_comm` are `__data_loc` 4-byte fields).
pub const SCHED_FORK_PARENT_PID_OFFSET: usize = 12;
pub const SCHED_FORK_CHILD_PID_OFFSET: usize = 20;

/// Per-CPU counter slots in `COUNTERS`.
pub const COUNTER_EXEC_TOTAL: u32 = 0;
pub const COUNTER_EVENTS_DROPPED: u32 = 1;
pub const COUNTER_CONNECT4_TOTAL: u32 = 2;
pub const COUNTER_CONNECT6_TOTAL: u32 = 3;
pub const COUNTER_CONNECT_EVENTS_DROPPED: u32 = 4;
pub const COUNTER_FORK_TOTAL: u32 = 5;
pub const COUNTER_EXIT_TOTAL: u32 = 6;
pub const COUNTER_MAP_ENTRIES: u32 = 7;

/// Default ring buffer size in bytes (256 KiB; power-of-two multiple of 4 KiB page size).
pub const DEFAULT_RINGBUF_BYTES: u32 = 256 * 1024;

/// Maximum tracked processes in `PROCESS_TABLE`.
pub const PROCESS_TABLE_MAX_ENTRIES: u32 = 16_384;

/// Shared kernel/userspace ABI event emitted on `sched_process_fork`,
/// `sched_process_exec`, and `sched_process_exit`.
///
/// Fields are ordered largest-alignment-first with explicit `reserved` bytes
/// so there is zero implicit padding anywhere in the struct.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ProcessEvent {
    /// Monotonic kernel timestamp in nanoseconds (`bpf_ktime_get_ns()`).
    pub timestamp_ns: u64,
    /// Task cgroup v2 ID (`bpf_get_current_cgroup_id()`).
    pub cgroup_id: u64,
    /// Subject process ID (child PID on fork, TGID on exec/exit).
    pub pid: u32,
    /// Parent process ID (parent PID on fork, tracked PPID from `PROCESS_TABLE` on exec/exit).
    pub ppid: u32,
    /// Thread ID (child PID on fork, kernel TID on exec/exit).
    pub tid: u32,
    /// Lifecycle event kind (`PROCESS_EVENT_EXEC`, `PROCESS_EVENT_FORK`, `PROCESS_EVENT_EXIT`).
    pub kind: u8,
    /// Explicit zeroed padding bytes.
    pub reserved: [u8; 3],
    /// Process command name (NUL-terminated).
    pub comm: [u8; TASK_COMM_LEN],
}

impl ProcessEvent {
    /// Returns a zero-initialized event with deterministic bytes.
    pub const fn zeroed() -> Self {
        Self {
            timestamp_ns: 0,
            cgroup_id: 0,
            pid: 0,
            ppid: 0,
            tid: 0,
            kind: 0,
            reserved: [0u8; 3],
            comm: [0u8; TASK_COMM_LEN],
        }
    }

    /// Decodes a `ProcessEvent` from a raw ring-buffer record slice.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < core::mem::size_of::<Self>() {
            return None;
        }
        // SAFETY: `ProcessEvent` is `#[repr(C)]`, contains only plain
        // integer/byte fields with no invalid bit patterns, and length is verified.
        Some(unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast::<Self>()) })
    }

    /// Returns a human-readable event kind label.
    pub const fn kind_name(&self) -> &'static str {
        match self.kind {
            PROCESS_EVENT_EXEC => "exec",
            PROCESS_EVENT_FORK => "fork",
            PROCESS_EVENT_EXIT => "exit",
            _ => "unknown",
        }
    }

    /// Returns the NUL-terminated command name bytes (excluding the trailing NUL).
    pub fn comm_bytes(&self) -> &[u8] {
        comm_bytes_slice(&self.comm)
    }

    /// Returns the command name as a `&str` if valid UTF-8, or `"<non-utf8>"`.
    pub fn comm_str(&self) -> &str {
        core::str::from_utf8(self.comm_bytes()).unwrap_or("<non-utf8>")
    }
}

/// Process identity entry stored in `PROCESS_TABLE` (keyed by TGID / userspace PID).
///
/// Populated on `sched_process_fork` and `sched_process_exec`, and removed when
/// the thread-group leader exits on `sched_process_exit`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ProcessInfo {
    /// Monotonic kernel timestamp when this process forked or executed.
    pub start_timestamp_ns: u64,
    /// Task cgroup v2 ID.
    pub cgroup_id: u64,
    /// Userspace process ID (TGID).
    pub pid: u32,
    /// Parent process ID (from `sched_process_fork`, or `0` if unknown).
    pub ppid: u32,
    /// Effective user ID (`bpf_get_current_uid_gid()` lower 32 bits).
    pub uid: u32,
    /// Explicit zeroed padding.
    pub reserved: u32,
    /// Process command name from `bpf_get_current_comm()`.
    pub comm: [u8; TASK_COMM_LEN],
}

impl ProcessInfo {
    pub const fn zeroed() -> Self {
        Self {
            start_timestamp_ns: 0,
            cgroup_id: 0,
            pid: 0,
            ppid: 0,
            uid: 0,
            reserved: 0,
            comm: [0u8; TASK_COMM_LEN],
        }
    }
}

/// Shared kernel/userspace ABI event emitted on `cgroup/connect4` and `cgroup/connect6`.
///
/// Byte order convention:
/// - `dst_ip`: raw network byte order (big-endian) matching `bpf_sock_addr.user_ip4`
///   (`dst_ip[0]`, remaining words zeroed) and `bpf_sock_addr.user_ip6` (`[u32; 4]`).
/// - `dst_port_be`: raw network byte order (`__be16`) matching the lower 16 bits of
///   `bpf_sock_addr.user_port`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ConnectionEvent {
    /// Monotonic kernel timestamp in nanoseconds (`bpf_ktime_get_ns()`).
    pub timestamp_ns: u64,
    /// Current task cgroup v2 ID (`bpf_get_current_cgroup_id()`).
    pub cgroup_id: u64,
    /// Process start timestamp looked up from `PROCESS_TABLE` (`0` if untracked).
    pub exec_timestamp_ns: u64,
    /// Userspace process ID (TGID).
    pub pid: u32,
    /// Parent process ID looked up from `PROCESS_TABLE` (`0` if untracked).
    pub ppid: u32,
    /// Kernel thread ID.
    pub tid: u32,
    /// Effective user ID (`bpf_get_current_uid_gid()` lower 32 bits).
    pub uid: u32,
    /// Destination IP in network byte order (`user_ip4` in word 0, or `user_ip6`).
    pub dst_ip: [u32; 4],
    /// Destination port in network byte order (`__be16`).
    pub dst_port_be: u16,
    /// Address family (`AF_INET` = 2 or `AF_INET6` = 10).
    pub family: u8,
    /// Socket protocol (`IPPROTO_TCP` = 6, `IPPROTO_UDP` = 17, etc.).
    pub protocol: u8,
    /// Explicit zeroed padding.
    pub reserved: u32,
    /// Process command name from `bpf_get_current_comm()` (NUL-terminated).
    pub comm: [u8; TASK_COMM_LEN],
}

impl ConnectionEvent {
    /// Returns a zero-initialized event with deterministic bytes.
    pub const fn zeroed() -> Self {
        Self {
            timestamp_ns: 0,
            cgroup_id: 0,
            exec_timestamp_ns: 0,
            pid: 0,
            ppid: 0,
            tid: 0,
            uid: 0,
            dst_ip: [0u32; 4],
            dst_port_be: 0,
            family: 0,
            protocol: 0,
            reserved: 0,
            comm: [0u8; TASK_COMM_LEN],
        }
    }

    /// Decodes a `ConnectionEvent` from a raw ring-buffer record slice.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < core::mem::size_of::<Self>() {
            return None;
        }
        // SAFETY: `ConnectionEvent` is `#[repr(C)]`, contains only plain
        // integer/byte fields with no invalid bit patterns, and length is verified.
        Some(unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast::<Self>()) })
    }

    /// Returns the destination port in host byte order.
    pub const fn dst_port(&self) -> u16 {
        u16::from_be(self.dst_port_be)
    }

    /// Decodes the destination IP address from raw network-byte-order words.
    pub fn dst_ip_addr(&self) -> Option<IpAddr> {
        match self.family {
            AF_INET => {
                let octets = self.dst_ip[0].to_ne_bytes();
                Some(IpAddr::V4(Ipv4Addr::new(
                    octets[0], octets[1], octets[2], octets[3],
                )))
            }
            AF_INET6 => {
                let w0 = self.dst_ip[0].to_ne_bytes();
                let w1 = self.dst_ip[1].to_ne_bytes();
                let w2 = self.dst_ip[2].to_ne_bytes();
                let w3 = self.dst_ip[3].to_ne_bytes();
                let octets = [
                    w0[0], w0[1], w0[2], w0[3], w1[0], w1[1], w1[2], w1[3], w2[0], w2[1], w2[2],
                    w2[3], w3[0], w3[1], w3[2], w3[3],
                ];
                Some(IpAddr::V6(Ipv6Addr::from(octets)))
            }
            _ => None,
        }
    }

    /// Returns a human-readable protocol label.
    pub const fn protocol_name(&self) -> &'static str {
        match self.protocol {
            IPPROTO_TCP => "tcp",
            IPPROTO_UDP => "udp",
            _ => "other",
        }
    }

    /// Returns whether this process was previously observed via fork/exec.
    pub const fn is_process_tracked(&self) -> bool {
        self.exec_timestamp_ns != 0
    }

    /// Returns the NUL-terminated command name bytes (excluding the trailing NUL).
    pub fn comm_bytes(&self) -> &[u8] {
        comm_bytes_slice(&self.comm)
    }

    /// Returns the command name as a `&str` if valid UTF-8, or `"<non-utf8>"`.
    pub fn comm_str(&self) -> &str {
        core::str::from_utf8(self.comm_bytes()).unwrap_or("<non-utf8>")
    }
}

fn comm_bytes_slice(comm: &[u8; TASK_COMM_LEN]) -> &[u8] {
    let len = comm.iter().position(|&b| b == 0).unwrap_or(TASK_COMM_LEN);
    &comm[..len]
}

/// Aggregates a slice of per-CPU counter values into a single total using
/// saturating addition.
pub fn sum_per_cpu(values: &[u64]) -> u64 {
    values.iter().copied().fold(0u64, u64::saturating_add)
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for ProcessEvent {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for ProcessInfo {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for ConnectionEvent {}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

    #[test]
    fn process_event_abi_layout() {
        assert_eq!(size_of::<ProcessEvent>(), 48);
        assert_eq!(align_of::<ProcessEvent>(), 8);
        assert_eq!(offset_of!(ProcessEvent, timestamp_ns), 0);
        assert_eq!(offset_of!(ProcessEvent, cgroup_id), 8);
        assert_eq!(offset_of!(ProcessEvent, pid), 16);
        assert_eq!(offset_of!(ProcessEvent, ppid), 20);
        assert_eq!(offset_of!(ProcessEvent, tid), 24);
        assert_eq!(offset_of!(ProcessEvent, kind), 28);
        assert_eq!(offset_of!(ProcessEvent, reserved), 29);
        assert_eq!(offset_of!(ProcessEvent, comm), 32);
    }

    #[test]
    fn process_info_abi_layout() {
        assert_eq!(size_of::<ProcessInfo>(), 48);
        assert_eq!(align_of::<ProcessInfo>(), 8);
        assert_eq!(offset_of!(ProcessInfo, start_timestamp_ns), 0);
        assert_eq!(offset_of!(ProcessInfo, cgroup_id), 8);
        assert_eq!(offset_of!(ProcessInfo, pid), 16);
        assert_eq!(offset_of!(ProcessInfo, ppid), 20);
        assert_eq!(offset_of!(ProcessInfo, uid), 24);
        assert_eq!(offset_of!(ProcessInfo, reserved), 28);
        assert_eq!(offset_of!(ProcessInfo, comm), 32);
    }

    #[test]
    fn connection_event_abi_layout() {
        assert_eq!(size_of::<ConnectionEvent>(), 80);
        assert_eq!(align_of::<ConnectionEvent>(), 8);
        assert_eq!(offset_of!(ConnectionEvent, timestamp_ns), 0);
        assert_eq!(offset_of!(ConnectionEvent, cgroup_id), 8);
        assert_eq!(offset_of!(ConnectionEvent, exec_timestamp_ns), 16);
        assert_eq!(offset_of!(ConnectionEvent, pid), 24);
        assert_eq!(offset_of!(ConnectionEvent, ppid), 28);
        assert_eq!(offset_of!(ConnectionEvent, tid), 32);
        assert_eq!(offset_of!(ConnectionEvent, uid), 36);
        assert_eq!(offset_of!(ConnectionEvent, dst_ip), 40);
        assert_eq!(offset_of!(ConnectionEvent, dst_port_be), 56);
        assert_eq!(offset_of!(ConnectionEvent, family), 58);
        assert_eq!(offset_of!(ConnectionEvent, protocol), 59);
        assert_eq!(offset_of!(ConnectionEvent, reserved), 60);
        assert_eq!(offset_of!(ConnectionEvent, comm), 64);
    }

    #[test]
    fn connection_event_ipv4_and_ipv6_decoding() {
        let mut v4 = ConnectionEvent::zeroed();
        v4.family = AF_INET;
        v4.protocol = IPPROTO_TCP;
        v4.dst_ip[0] = u32::from_ne_bytes([192, 0, 2, 42]);
        v4.dst_port_be = 443u16.to_be();
        v4.exec_timestamp_ns = 999;
        v4.ppid = 100;
        v4.comm[..4].copy_from_slice(b"curl");

        assert_eq!(
            v4.dst_ip_addr(),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)))
        );
        assert_eq!(v4.dst_port(), 443);
        assert_eq!(v4.protocol_name(), "tcp");
        assert!(v4.is_process_tracked());
        assert_eq!(v4.comm_str(), "curl");

        let raw = unsafe {
            core::slice::from_raw_parts(
                (&v4 as *const ConnectionEvent).cast::<u8>(),
                size_of::<ConnectionEvent>(),
            )
        };
        assert_eq!(ConnectionEvent::from_bytes(raw), Some(v4));
        assert_eq!(ConnectionEvent::from_bytes(&raw[..79]), None);

        let mut v6 = ConnectionEvent::zeroed();
        v6.family = AF_INET6;
        v6.protocol = IPPROTO_UDP;
        v6.dst_ip = [
            u32::from_ne_bytes([0x20, 0x01, 0x0d, 0xb8]),
            0,
            0,
            u32::from_ne_bytes([0x00, 0x00, 0x00, 0x01]),
        ];
        v6.dst_port_be = 53u16.to_be();

        assert_eq!(
            v6.dst_ip_addr(),
            Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)))
        );
        assert_eq!(v6.dst_port(), 53);
        assert_eq!(v6.protocol_name(), "udp");
        assert!(!v6.is_process_tracked());
    }

    #[test]
    fn process_event_roundtrip_and_comm_parsing() {
        let mut ev = ProcessEvent::zeroed();
        ev.timestamp_ns = 123_456_789;
        ev.cgroup_id = 42;
        ev.pid = 1001;
        ev.ppid = 1000;
        ev.tid = 1002;
        ev.kind = PROCESS_EVENT_FORK;
        ev.comm[..4].copy_from_slice(b"bash");

        assert_eq!(ev.comm_str(), "bash");
        assert_eq!(ev.kind_name(), "fork");

        let raw = unsafe {
            core::slice::from_raw_parts(
                (&ev as *const ProcessEvent).cast::<u8>(),
                size_of::<ProcessEvent>(),
            )
        };
        assert_eq!(ProcessEvent::from_bytes(raw), Some(ev));
        assert_eq!(ProcessEvent::from_bytes(&raw[..47]), None);
    }

    #[test]
    fn process_event_full_comm_without_nul() {
        let mut ev = ProcessEvent::zeroed();
        ev.comm = *b"0123456789abcdef";
        assert_eq!(ev.comm_str(), "0123456789abcdef");
    }

    #[test]
    fn sum_per_cpu_aggregates_all_cpus() {
        assert_eq!(sum_per_cpu(&[]), 0);
        assert_eq!(sum_per_cpu(&[12, 8, 15, 7]), 42);
        assert_eq!(sum_per_cpu(&[u64::MAX, 1]), u64::MAX);
    }
}
