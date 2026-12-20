# AGENTS.md — Sentinel

Guidance for AI coding agents working on **Sentinel**, a Linux runtime security and workload network enforcement system built in **Rust** with **Aya** (`aya` / `aya-ebpf`).

---

## 1. Architecture Overview

Sentinel strictly separates the **control plane** (userspace) from the **enforcement plane** (Linux kernel space):

- **Enforcement Plane (eBPF / Kernel Space):** Restricted, verifier-checked Rust `#![no_std]` programs compiled to eBPF bytecode and JIT-compiled by the Linux kernel. Programs execute synchronously on kernel hooks, perform bounded lookups in BPF maps, and return allow/deny decisions **entirely inside the kernel** with zero synchronous round-trips to userspace.
- **Control Plane (Rust Userspace Agent):** Parses YAML security policies, loads and attaches eBPF programs via the `bpf()` syscall, updates BPF policy maps dynamically (without recompiling or reloading eBPF programs), consumes asynchronous telemetry from ring buffers, and aggregates per-CPU metrics.

---

## 2. Repository Structure & Status

Workspace layout (Aya 0.16 / `aya-ebpf` 0.3 / `aya-build` 0.2.1, Rust Edition 2024):

- `Cargo.toml` — Workspace root (`default-members = ["sentinel", "sentinel-common"]`).
- `sentinel-common/` — `#![no_std]` crate defining shared kernel/userspace ABI types (`#[repr(C)]` `ProcessEvent`, `ProcessInfo`, and `ConnectionEvent` with `ppid` lineage and network-byte-order IPv4/IPv6 & port decoding, `sched_process_fork` offset constants, counter slot constants, `sum_per_cpu`, and layout/roundtrip unit tests).
- `sentinel-ebpf/` — `#![no_std]` eBPF programs compiled via `aya-build` + `bpf-linker` to `bpfel-unknown-none`:
  - `src/main.rs` — `sched_process_fork` / `sched_process_exec` / `sched_process_exit` tracepoints (populating/cleaning `PROCESS_TABLE: HashMap<u32, ProcessInfo>` with parent-child `ppid` lineage and emitting `ProcessEvent` over `PROCESS_EVENTS`), plus `cgroup/connect4` and `cgroup/connect6` observability hooks emitting `ConnectionEvent` over `CONNECT_EVENTS` and tracking per-CPU counters in `COUNTERS`.
  - `src/verifier_labs.rs` — Deliberately verifier-rejected tracepoint programs (`lab_null_deref`, `lab_oob_read`, `lab_unbounded_loop`) for verifier diagnostics practice.
- `sentinel/` — Userspace Rust control plane (`aya`, `tokio`, `clap`):
  - `src/cgroup.rs` — Cgroup v2 manager creating/cleaning managed workload cgroups under `/sys/fs/cgroup/sentinel/<name>`, reading kernel `cgroup_id` (`st_ino`), and blocking `/sys/fs/cgroup` root unless `--allow-root-cgroup` is set.
  - `src/workload.rs` — Race-free `pre_exec` workload launcher (writing `"0\n"` to `cgroup.procs` before `execve`) and multi-workload `WorkloadTracker` indexing process trees and connections by `cgroup_id`.
  - `src/main.rs` — Verifies tracefs `sched_process_fork` offsets at startup, attaches process & cgroup hooks, runs simultaneous `--workload NAME=CMD` instances or passive `--cgroup-path` monitoring, and consumes `PROCESS_EVENTS` and `CONNECT_EVENTS` asynchronously via Tokio `AsyncFd`.

---

## 3. Kernel Hooks & BPF Maps

### Hooks

| Hook | Program Type / Family | Trigger | Purpose |
| --- | --- | --- | --- |
| `sched_process_exec` | Tracepoint | Successful program execution | Process monitoring |
| `sched_process_fork` | Tracepoint | Task creation | Process hierarchy tracking |
| `sched_process_exit` | Tracepoint | Task termination | Process state cleanup |
| `cgroup/connect4` | `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` | IPv4 connection request | TCP/UDP connect enforcement |
| `cgroup/connect6` | `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` | IPv6 connection request | TCP/UDP connect enforcement |
| `cgroup/sendmsg4` | `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` | Unconnected IPv4 UDP send | UDP enforcement |
| `cgroup/sendmsg6` | `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` | Unconnected IPv6 UDP send | UDP enforcement |

- **`cgroup_sock_addr` return convention:** `1` = **ALLOW**, `0` = **DENY**.
- **Scope boundary:** Cgroup socket-address hooks enforce at socket connection/send decision points with socket/task context. They are **not** a full packet-level firewall (XDP/TC); do not design per-packet inspection logic into these hooks.

### BPF Maps

| Map Type | Sentinel Role |
| --- | --- |
| `HashMap` | Process metadata & exact-match network policies (destination IP, port, protocol, workload/cgroup identity) |
| `LpmTrie` | IP subnet / CIDR network policies (longest-prefix match) |
| `Array` | Runtime configuration flags (e.g., default allow/deny, enforcement mode) |
| `PerCpuHashMap` | High-frequency per-CPU statistics (allowed/denied connections, hook invocations) |
| `PerCpuArray` | Dropped telemetry event counters & scratch buffers |
| `LruHashMap` | Capacity-limited cache for temporary metadata |
| `RingBuf` | Asynchronous security telemetry stream to userspace |

---

## 4. Non-Negotiable Invariants

1. **Enforcement never depends on telemetry.**
   If `RingBuf` reservation fails (buffer full), the eBPF program **must still enforce the policy decision** (`0` or `1`) and increment a per-CPU dropped-event counter.
2. **No userspace round-trips on the hot enforcement path.**
   Policy decisions must resolve directly via BPF map lookups inside the kernel hook.
3. **Dynamic policy updates without program reload.**
   Changing YAML policies must translate into BPF map updates from userspace. Never require recompiling or re-attaching eBPF programs to apply policy changes.
4. **Policies compile to lookup structures, never linear scans.**
   Do not iterate over rule lists inside eBPF programs. Compile rules into `HashMap` / `LpmTrie` entries in userspace.
5. **The verifier proves kernel safety, not policy correctness.**
   Passing the kernel verifier only guarantees memory/termination/helper safety. Always write explicit policy-correctness tests (including default-deny and edge cases).

---

## 5. eBPF, Aya & Verifier Engineering Rules

Passing `rustc` does **not** guarantee passing the Linux kernel eBPF verifier, which performs abstract interpretation over compiled BPF bytecode. Follow these rules strictly in `sentinel-ebpf` and `sentinel-common`:

### Shared ABI (`sentinel-common`)
- Mark every struct crossing kernel/userspace (map keys, map values, ring-buffer events) with `#[repr(C)]`.
- Eliminate implicit struct padding: order fields from largest alignment to smallest and add explicit `reserved` / padding fields so every byte is deterministic.
- Zero-initialize or explicitly assign every field (including reserved bytes) before writing to maps or ring buffers—uninitialized padding causes hash-map lookup mismatches and can fail verification or leak kernel stack bytes.
- Document and enforce byte order explicitly (network byte order / big-endian vs. host byte order) for IP addresses and ports; keep conversions consistent on one side (prefer matching kernel context byte order in maps to avoid repeated conversions in hot hooks).
- Add compile-time or unit-test assertions for `core::mem::size_of::<T>()` and `core::mem::align_of::<T>()` on all ABI types.

### Verifier & Memory Safety (`sentinel-ebpf`)
- **Null checks before dereference:** Treat every map lookup pointer (`PTR_TO_MAP_VALUE_OR_NULL`) as nullable and explicitly branch before dereferencing.
- **512-byte BPF stack limit:** Keep stack frames minimal. Never allocate large structs or arrays on the eBPF stack; populate large events directly inside reserved `RingBuf` entries or `PerCpuArray` scratch maps.
- **Explicit bounds checks:** Prove index/slice bounds with simple unsigned comparisons before indexing; avoid complex branching inside loops that causes verifier state explosion.
- **No unbounded loops:** Only use strictly bounded loops with small constant upper bounds (or kernel-supported bounded iterators).
- **No panics or allocation:** `sentinel-ebpf` is `#![no_std]` with no allocator. Never call `.unwrap()`, `.expect()`, or formatting machinery that can emit panic branches or bloat bytecode; handle errors explicitly and return a deterministic decision.
- **Program-type-valid helpers only:** Verify that every BPF helper (e.g., `bpf_get_current_pid_tgid`, `bpf_get_current_comm`, `bpf_get_current_cgroup_id`, `bpf_ktime_get_ns`, `bpf_ringbuf_*`, `bpf_probe_read_kernel`) is permitted for the specific hook's program type.

### Concurrency
- Never perform non-atomic read-modify-write updates on shared `HashMap`/`Array` counters across CPUs.
- Prefer `PerCpuArray` / `PerCpuHashMap` for counters and aggregate across CPUs in userspace. Use explicit atomics only when strict cross-CPU coherence is required.

---

## 6. Build, Test & Environment Safety

### Host vs. Target Environment
- **eBPF execution requires Linux.** On macOS or non-Linux hosts, run `cargo check` / userspace unit tests locally, but perform eBPF loading, verifier checks, and integration tests inside a dedicated **Linux VM** (e.g., Lima, OrbStack, Multipass, or QEMU) with cgroup v2 mounted and `CAP_BPF` / `CAP_SYS_ADMIN` (or root).
- Never assume the local shell can invoke `bpf()` syscalls without first verifying `uname -s == Linux`.

### Cgroup Enforcement Safety (Critical)
- **Never attach enforcement hooks (`cgroup/connect*`, `cgroup/sendmsg*`) to the host's root cgroup (`/sys/fs/cgroup`) or to the cgroup running SSH/system daemons.**
- Always create and target an isolated test cgroup (e.g., `/sys/fs/cgroup/sentinel-test`) inside a disposable Linux VM when developing or testing enforcement hooks.

### Build & Run Commands
- **Portable ABI unit tests (macOS or Linux):**
  ```bash
  cargo test -p sentinel-common
  ```
- **Linux VM build & run (OrbStack `ubuntu` VM, using a VM-local target dir to avoid macOS/Linux artifact collisions):**
  ```bash
  orb -m ubuntu bash -lc 'export PATH="$HOME/.cargo/bin:$PATH" CARGO_TARGET_DIR=/tmp/sentinel-target && cd /Users/paul/Documents/Projects/2026/sentinel && cargo test && cargo build'
  orb -m ubuntu bash -lc 'sudo RUST_LOG=info /tmp/sentinel-target/debug/sentinel'
  ```
- **Launch multiple simultaneous isolated workloads in dedicated cgroups v2 (Linux VM):**
  ```bash
  orb -m ubuntu bash -lc 'sudo RUST_LOG=info /tmp/sentinel-target/debug/sentinel --workload "web=sh -c \"uname -r; sleep 0.2\"" --workload "worker=sh -c \"date; sleep 0.1\""'
  ```
- **Run IPv4/IPv6 cgroup network observability in an existing isolated test cgroup (Linux VM):**
  ```bash
  orb -m ubuntu bash -lc 'sudo mkdir -p /sys/fs/cgroup/sentinel-test && sudo RUST_LOG=info /tmp/sentinel-target/debug/sentinel --cgroup-path /sys/fs/cgroup/sentinel-test'
  ```
- **Test ring-buffer saturation & dropped-event accounting (Linux VM):**
  ```bash
  orb -m ubuntu bash -lc 'sudo RUST_LOG=info /tmp/sentinel-target/debug/sentinel --duration 3 --ringbuf-bytes 4096 --consumer-delay-ms 1500 --quiet-events'
  ```
- **Run deliberate verifier-rejection labs (Linux VM):**
  ```bash
  orb -m ubuntu bash -lc 'sudo RUST_LOG=info /tmp/sentinel-target/debug/sentinel --verifier-lab null-deref'
  orb -m ubuntu bash -lc 'sudo RUST_LOG=info /tmp/sentinel-target/debug/sentinel --verifier-lab oob-read'
  orb -m ubuntu bash -lc 'sudo RUST_LOG=info /tmp/sentinel-target/debug/sentinel --verifier-lab unbounded-loop'
  ```

### Testing Strategy
1. **Portable unit tests (run anywhere):**
   - YAML policy parsing and compilation to map key/value representations.
   - Shared ABI layout, size, alignment, and endianness tests in `sentinel-common`.
   - Userspace ring-buffer decoding and per-CPU metric aggregation logic.
2. **Linux kernel & verifier tests (run in Linux VM):**
   - Load all eBPF programs into the kernel to verify bytecode acceptance (capture full verifier logs on failure).
   - Integration tests inside a dedicated test cgroup verifying allow/deny behavior for IPv4, IPv6, TCP, and unconnected UDP, dynamic policy updates, and telemetry delivery under ring-buffer pressure.

### Debugging Verifier Rejections
When the kernel verifier rejects a program:
1. Capture the complete verifier log (increase log buffer size if truncated).
2. Inspect the failing instruction's register state (`R0`–`R10`), inferred pointer types (e.g., `PTR_TO_MAP_VALUE_OR_NULL`), and scalar bounds (`umin`/`umax`/`smin`/`smax`).
3. Check for LLVM optimizations that obscured a bounds check or split a pointer check across registers; simplify control flow or use explicit unsigned masks/bounds checks.

---

## 7. Agent Workflow Guidelines

- **Before editing `sentinel-common`:** Check all callers in both `sentinel-ebpf` and userspace crates; verify `#[repr(C)]` layout, padding, and endianness invariants.
- **Before editing `sentinel-ebpf`:** Confirm helper availability for the target hook, stack footprint (< 512 bytes), null/bounds checks, and that enforcement does not depend on telemetry success.
- **When implementing policies:** Default-deny semantics must be explicit; ensure process lifecycle hooks (`fork`/`exec`/`exit`) clean up map state on `sched_process_exit` to prevent map exhaustion.
- **Keep this file accurate:** Whenever the Cargo workspace, crate names, build toolchains (`bpf-linker`, nightly Rust, `xtask`), or test commands are introduced or changed, update Sections 2 and 6 immediately.

### Key References
- Aya Book (Tracepoints, Cgroup programs, Maps): https://aya-rs.dev/book/
- Linux Kernel BPF Verifier Docs: https://docs.kernel.org/bpf/verifier.html
- Linux Kernel BPF Maps & Ring Buffer Docs: https://docs.kernel.org/bpf/maps.html and https://docs.kernel.org/bpf/ringbuf.html
- `BPF_PROG_TYPE_CGROUP_SOCK_ADDR`: https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_CGROUP_SOCK_ADDR/
