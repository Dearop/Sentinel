mod cgroup;
mod workload;

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use aya::{
    EbpfLoader,
    maps::{PerCpuArray, RingBuf},
    programs::{CgroupSockAddr, TracePoint, links::CgroupAttachMode},
};
use clap::{Parser, ValueEnum};
use log::{debug, info, warn};
use sentinel_common::{
    COUNTER_CONNECT_EVENTS_DROPPED, COUNTER_CONNECT4_TOTAL, COUNTER_CONNECT6_TOTAL,
    COUNTER_EVENTS_DROPPED, COUNTER_EXEC_TOTAL, COUNTER_EXIT_TOTAL, COUNTER_FORK_TOTAL,
    ConnectionEvent, DEFAULT_RINGBUF_BYTES, ProcessEvent, SCHED_FORK_CHILD_PID_OFFSET,
    SCHED_FORK_PARENT_PID_OFFSET, sum_per_cpu,
};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::signal;

use crate::cgroup::{CgroupManager, DEFAULT_CGROUP_ROOT, validate_cgroup_path};
use crate::workload::{WorkloadSpec, WorkloadTracker, spawn_in_cgroup};

const SCHED_FORK_FORMAT_PATH: &str = "/sys/kernel/tracing/events/sched/sched_process_fork/format";

#[derive(Debug, Clone, Copy, ValueEnum)]
enum VerifierLab {
    /// Dereference PTR_TO_MAP_VALUE_OR_NULL without a NULL check.
    NullDeref,
    /// Out-of-bounds map value read using an unchecked runtime index.
    OobRead,
    /// Unbounded loop whose termination condition cannot be proven.
    UnboundedLoop,
}

impl VerifierLab {
    fn program_name(self) -> &'static str {
        match self {
            Self::NullDeref => "lab_null_deref",
            Self::OobRead => "lab_oob_read",
            Self::UnboundedLoop => "lab_unbounded_loop",
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "sentinel",
    about = "Sentinel eBPF process monitor, workload isolation manager, and network observer"
)]
struct Opt {
    /// Run a deliberate eBPF verifier rejection experiment instead of monitoring.
    #[arg(long, value_enum)]
    verifier_lab: Option<VerifierLab>,

    /// Launch one or more isolated workloads in dedicated cgroups v2 (`NAME=COMMAND`).
    /// May be specified multiple times to run simultaneous isolated workloads.
    #[arg(long = "workload", value_name = "NAME=COMMAND")]
    workloads: Vec<String>,

    /// Managed parent cgroup v2 directory used when `--workload` is specified.
    #[arg(long, default_value = DEFAULT_CGROUP_ROOT)]
    cgroup_root: PathBuf,

    /// Attach `cgroup/connect4` and `cgroup/connect6` to an existing cgroup v2 directory
    /// in passive mode (mutually exclusive with `--workload`).
    #[arg(long, conflicts_with = "workloads")]
    cgroup_path: Option<PathBuf>,

    /// Explicitly allow attaching cgroup hooks to `/sys/fs/cgroup` (unsafe; discouraged).
    #[arg(long, default_value_t = false)]
    allow_root_cgroup: bool,

    /// Optional duration in seconds before exiting (default: wait for workloads or Ctrl-C).
    #[arg(long)]
    duration: Option<u64>,

    /// Ring buffer size in bytes (must be a power-of-two multiple of kernel page size).
    #[arg(long, default_value_t = DEFAULT_RINGBUF_BYTES)]
    ringbuf_bytes: u32,

    /// Optional delay (ms) before the userspace ring-buffer consumers begin draining,
    /// useful for testing ring-buffer saturation and dropped-event accounting.
    #[arg(long, default_value_t = 0)]
    consumer_delay_ms: u64,

    /// Suppress per-event log lines (still consumes and counts every event).
    #[arg(long, default_value_t = false)]
    quiet_events: bool,

    /// In `--workload` mode, also log process events from outside managed workloads.
    #[arg(long, default_value_t = false)]
    all_events: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let opt = Opt::parse();

    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    // Bump memlock rlimit for older kernels without memcg-based BPF accounting.
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {ret}");
    }

    let mut ebpf = EbpfLoader::new()
        .map_max_entries("PROCESS_EVENTS", opt.ringbuf_bytes)
        .map_max_entries("CONNECT_EVENTS", opt.ringbuf_bytes)
        .load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/sentinel"
        )))
        .context("failed to load eBPF ELF object")?;

    if let Some(lab) = opt.verifier_lab {
        let prog_name = lab.program_name();
        info!("Attempting to load verifier lab program '{prog_name}'...");
        let program: &mut TracePoint = ebpf
            .program_mut(prog_name)
            .ok_or_else(|| anyhow!("program '{prog_name}' not found in ELF"))?
            .try_into()?;
        match program.load() {
            Ok(()) => {
                warn!("Unexpectedly passed the kernel verifier: '{prog_name}'");
            }
            Err(err) => {
                println!("=== Kernel verifier rejected '{prog_name}' ===");
                println!("{err:#}");
            }
        }
        return Ok(());
    }

    // Parse workload specs before mutating kernel/cgroup state.
    let workload_specs: Vec<WorkloadSpec> = opt
        .workloads
        .iter()
        .map(|raw| WorkloadSpec::parse(raw))
        .collect::<anyhow::Result<_>>()?;

    // Verify tracefs field layout matches our compiled `sched_process_fork` offsets.
    verify_sched_fork_offsets()?;

    // Attach process lifecycle tracepoints (`fork` -> `exec` -> `exit`).
    attach_tracepoint(&mut ebpf, "sched_process_fork", "sched", "sched_process_fork")?;
    attach_tracepoint(&mut ebpf, "sched_process_exec", "sched", "sched_process_exec")?;
    attach_tracepoint(&mut ebpf, "sched_process_exit", "sched", "sched_process_exit")?;
    info!(
        "Attached sched:{{fork,exec,exit}} tracepoints (ringbuf = {} bytes)",
        opt.ringbuf_bytes
    );

    let tracker = Arc::new(Mutex::new(WorkloadTracker::default()));
    let mut cgroup_manager: Option<CgroupManager> = None;
    let mut managed_workloads = Vec::new();

    // Attach cgroup/connect4 & cgroup/connect6 either to our managed workload root
    // (inherited by all simultaneous child workload cgroups) or to an explicit --cgroup-path.
    let cgroup_enabled = if !workload_specs.is_empty() {
        let mut mgr = CgroupManager::new(opt.cgroup_root.clone(), opt.allow_root_cgroup)?;
        let root_file = mgr.open_root_dir()?;
        attach_cgroup_connect_hooks(&mut ebpf, &root_file, mgr.root_path())?;

        for spec in &workload_specs {
            let cg = mgr.create_workload_cgroup(&spec.name)?;
            info!(
                "Created workload cgroup '{}' at {} (cgroup_id={})",
                cg.name,
                cg.path.display(),
                cg.cgroup_id
            );
            tracker.lock().unwrap().register(&cg);
            managed_workloads.push((spec.clone(), cg));
        }
        cgroup_manager = Some(mgr);
        true
    } else if let Some(ref cgroup_path) = opt.cgroup_path {
        validate_cgroup_path(cgroup_path, opt.allow_root_cgroup)?;
        let cgroup_file = std::fs::File::open(cgroup_path)
            .with_context(|| format!("failed to open cgroup path {}", cgroup_path.display()))?;
        attach_cgroup_connect_hooks(&mut ebpf, &cgroup_file, cgroup_path)?;
        true
    } else {
        info!("No --workload or --cgroup-path specified; cgroup network hooks not attached");
        false
    };

    let process_ring_buf = RingBuf::try_from(
        ebpf.take_map("PROCESS_EVENTS")
            .ok_or_else(|| anyhow!("map 'PROCESS_EVENTS' not found in ELF"))?,
    )
    .context("failed to open PROCESS_EVENTS ring buffer")?;

    let connect_ring_buf = RingBuf::try_from(
        ebpf.take_map("CONNECT_EVENTS")
            .ok_or_else(|| anyhow!("map 'CONNECT_EVENTS' not found in ELF"))?,
    )
    .context("failed to open CONNECT_EVENTS ring buffer")?;

    let counters: PerCpuArray<_, u64> = PerCpuArray::try_from(
        ebpf.map("COUNTERS")
            .ok_or_else(|| anyhow!("map 'COUNTERS' not found in ELF"))?,
    )
    .context("failed to open COUNTERS per-CPU map")?;

    let process_received = Arc::new(AtomicU64::new(0));
    let process_decode_errors = Arc::new(AtomicU64::new(0));
    let connect_received = Arc::new(AtomicU64::new(0));
    let connect_decode_errors = Arc::new(AtomicU64::new(0));

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let filter_to_workloads = !managed_workloads.is_empty() && !opt.all_events;

    let process_consumer = {
        let tracker = Arc::clone(&tracker);
        spawn_ringbuf_consumer(
            process_ring_buf,
            shutdown_rx.clone(),
            opt.consumer_delay_ms,
            Arc::clone(&process_received),
            Arc::clone(&process_decode_errors),
            opt.quiet_events,
            move |bytes, quiet| match ProcessEvent::from_bytes(bytes) {
                Some(event) => {
                    let workload_name = tracker
                        .lock()
                        .unwrap()
                        .record_process_event(&event)
                        .map(str::to_string);
                    if !quiet && (!filter_to_workloads || workload_name.is_some()) {
                        let wl_tag = workload_name
                            .as_deref()
                            .map(|w| format!(" workload={w}"))
                            .unwrap_or_default();
                        info!(
                            "[{}]{wl_tag} pid={} ppid={} tid={} cgroup_id={} ts_ns={} comm={}",
                            event.kind_name(),
                            event.pid,
                            event.ppid,
                            event.tid,
                            event.cgroup_id,
                            event.timestamp_ns,
                            event.comm_str()
                        );
                    }
                    true
                }
                None => {
                    warn!(
                        "malformed PROCESS_EVENTS record ({} bytes, expected >= {})",
                        bytes.len(),
                        core::mem::size_of::<ProcessEvent>()
                    );
                    false
                }
            },
        )
    };

    let connect_consumer = {
        let tracker = Arc::clone(&tracker);
        spawn_ringbuf_consumer(
            connect_ring_buf,
            shutdown_rx,
            opt.consumer_delay_ms,
            Arc::clone(&connect_received),
            Arc::clone(&connect_decode_errors),
            opt.quiet_events,
            move |bytes, quiet| match ConnectionEvent::from_bytes(bytes) {
                Some(event) => {
                    let workload_name = tracker
                        .lock()
                        .unwrap()
                        .record_connection_event(&event)
                        .map(str::to_string);
                    if !quiet {
                        let dst = format_destination(&event);
                        let wl_tag = workload_name
                            .as_deref()
                            .map(|w| format!(" workload={w}"))
                            .unwrap_or_default();
                        info!(
                            "[connect]{wl_tag} proto={} dst={} pid={} ppid={} tid={} uid={} cgroup_id={} comm={} tracked={} ts_ns={}",
                            event.protocol_name(),
                            dst,
                            event.pid,
                            event.ppid,
                            event.tid,
                            event.uid,
                            event.cgroup_id,
                            event.comm_str(),
                            event.is_process_tracked(),
                            event.timestamp_ns
                        );
                    }
                    true
                }
                None => {
                    warn!(
                        "malformed CONNECT_EVENTS record ({} bytes, expected >= {})",
                        bytes.len(),
                        core::mem::size_of::<ConnectionEvent>()
                    );
                    false
                }
            },
        )
    };

    // Launch all configured workloads simultaneously, each isolated in its own cgroup v2.
    let mut workload_handles = Vec::new();
    for (spec, cg) in &managed_workloads {
        let mut child = spawn_in_cgroup(spec, cg)?;
        let spawned_pid = child.id().unwrap_or(0);
        if spawned_pid != 0 {
            tracker
                .lock()
                .unwrap()
                .set_spawned_pid(cg.cgroup_id, spawned_pid);
        }
        info!(
            "Launched workload '{}' (spawned_pid={}, cgroup_id={}): {}",
            spec.name, spawned_pid, cg.cgroup_id, spec.command
        );
        let name = spec.name.clone();
        workload_handles.push(tokio::spawn(async move {
            let status = child.wait().await;
            (name, status)
        }));
    }

    let mut aborted_early = false;

    if !workload_handles.is_empty() {
        let wait_all = async {
            let mut results = Vec::with_capacity(workload_handles.len());
            for handle in workload_handles {
                results.push(handle.await);
            }
            results
        };

        let results = match opt.duration {
            Some(secs) => {
                tokio::select! {
                    res = wait_all => Some(res),
                    _ = tokio::time::sleep(Duration::from_secs(secs)) => {
                        warn!("Duration {secs}s reached; terminating remaining workloads...");
                        aborted_early = true;
                        None
                    }
                    res = signal::ctrl_c() => {
                        res?;
                        warn!("Ctrl-C received; terminating remaining workloads...");
                        aborted_early = true;
                        None
                    }
                }
            }
            None => {
                tokio::select! {
                    res = wait_all => Some(res),
                    res = signal::ctrl_c() => {
                        res?;
                        warn!("Ctrl-C received; terminating remaining workloads...");
                        aborted_early = true;
                        None
                    }
                }
            }
        };

        if let Some(results) = results {
            for join_res in results {
                let (name, status_res) = join_res.context("workload wait task panicked")?;
                match status_res {
                    Ok(status) => info!("Workload '{name}' exited with status {status}"),
                    Err(err) => warn!("Failed waiting for workload '{name}': {err}"),
                }
            }
            // Brief grace window so final kernel exit/connect events flush into the ring buffers.
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    } else {
        let mut poll_interval = tokio::time::interval(Duration::from_secs(1));
        poll_interval.tick().await;

        match opt.duration {
            Some(secs) => {
                info!("Monitoring for {secs}s...");
                let deadline = tokio::time::sleep(Duration::from_secs(secs));
                tokio::pin!(deadline);
                loop {
                    tokio::select! {
                        _ = &mut deadline => break,
                        res = signal::ctrl_c() => { res?; break; }
                        _ = poll_interval.tick() => {
                            log_metrics(
                                "snapshot",
                                &counters,
                                &process_received,
                                &process_decode_errors,
                                &connect_received,
                                &connect_decode_errors,
                                cgroup_enabled,
                            )?;
                        }
                    }
                }
            }
            None => {
                info!("Monitoring active. Press Ctrl-C to exit...");
                loop {
                    tokio::select! {
                        res = signal::ctrl_c() => { res?; break; }
                        _ = poll_interval.tick() => {
                            log_metrics(
                                "snapshot",
                                &counters,
                                &process_received,
                                &process_decode_errors,
                                &connect_received,
                                &connect_decode_errors,
                                cgroup_enabled,
                            )?;
                        }
                    }
                }
            }
        }
    }

    let _ = shutdown_tx.send(true);
    process_consumer
        .await
        .context("process ring-buffer consumer task panicked")??;
    connect_consumer
        .await
        .context("connect ring-buffer consumer task panicked")??;

    {
        let tracker_guard = tracker.lock().unwrap();
        if !tracker_guard.is_empty() {
            for line in tracker_guard.summaries() {
                info!("[workload summary] {line}");
            }
        }
    }

    log_metrics(
        "final",
        &counters,
        &process_received,
        &process_decode_errors,
        &connect_received,
        &connect_decode_errors,
        cgroup_enabled,
    )?;

    // Drop eBPF programs/links before removing managed cgroups so cgroups have no lingering refs.
    drop(counters);
    drop(ebpf);
    if let Some(mut mgr) = cgroup_manager {
        mgr.cleanup(aborted_early);
        info!("Cleaned up managed cgroups under {}", opt.cgroup_root.display());
    }

    info!("Exiting...");
    Ok(())
}

fn attach_tracepoint(
    ebpf: &mut aya::Ebpf,
    prog_name: &str,
    category: &str,
    name: &str,
) -> anyhow::Result<()> {
    let prog: &mut TracePoint = ebpf
        .program_mut(prog_name)
        .ok_or_else(|| anyhow!("program '{prog_name}' not found in ELF"))?
        .try_into()?;
    prog.load()
        .with_context(|| format!("failed to load tracepoint program '{prog_name}'"))?;
    prog.attach(category, name)
        .with_context(|| format!("failed to attach tracepoint {category}:{name}"))?;
    Ok(())
}

fn attach_cgroup_connect_hooks(
    ebpf: &mut aya::Ebpf,
    cgroup_file: &std::fs::File,
    cgroup_path: &std::path::Path,
) -> anyhow::Result<()> {
    let connect4: &mut CgroupSockAddr = ebpf
        .program_mut("cgroup_connect4")
        .ok_or_else(|| anyhow!("program 'cgroup_connect4' not found in ELF"))?
        .try_into()?;
    connect4
        .load()
        .context("failed to load cgroup_connect4 program")?;
    connect4
        .attach(cgroup_file, CgroupAttachMode::default())
        .with_context(|| {
            format!(
                "failed to attach cgroup_connect4 to {}",
                cgroup_path.display()
            )
        })?;

    let connect6: &mut CgroupSockAddr = ebpf
        .program_mut("cgroup_connect6")
        .ok_or_else(|| anyhow!("program 'cgroup_connect6' not found in ELF"))?
        .try_into()?;
    connect6
        .load()
        .context("failed to load cgroup_connect6 program")?;
    connect6
        .attach(cgroup_file, CgroupAttachMode::default())
        .with_context(|| {
            format!(
                "failed to attach cgroup_connect6 to {}",
                cgroup_path.display()
            )
        })?;

    info!(
        "Attached cgroup/connect4 and cgroup/connect6 to {}",
        cgroup_path.display()
    );
    Ok(())
}

/// Verifies at startup that the running kernel's `sched:sched_process_fork` tracepoint
/// layout matches the compile-time field offsets used by `sentinel-ebpf`.
fn verify_sched_fork_offsets() -> anyhow::Result<()> {
    let content = std::fs::read_to_string(SCHED_FORK_FORMAT_PATH)
        .with_context(|| format!("failed to read {SCHED_FORK_FORMAT_PATH}"))?;
    let (parent_off, child_off) = parse_sched_fork_offsets(&content)?;
    if parent_off != SCHED_FORK_PARENT_PID_OFFSET || child_off != SCHED_FORK_CHILD_PID_OFFSET {
        bail!(
            "sched_process_fork tracepoint layout mismatch: kernel has parent_pid@{parent_off}, \
             child_pid@{child_off}, but sentinel-ebpf expects parent_pid@{SCHED_FORK_PARENT_PID_OFFSET}, \
             child_pid@{SCHED_FORK_CHILD_PID_OFFSET}"
        );
    }
    Ok(())
}

fn parse_sched_fork_offsets(format_text: &str) -> anyhow::Result<(usize, usize)> {
    let mut parent_off = None;
    let mut child_off = None;

    for line in format_text.lines() {
        let trimmed = line.trim();
        if trimmed.contains("parent_pid;") {
            parent_off = extract_tracefs_offset(trimmed);
        } else if trimmed.contains("child_pid;") {
            child_off = extract_tracefs_offset(trimmed);
        }
    }

    let parent = parent_off.ok_or_else(|| anyhow!("parent_pid offset not found in tracefs format"))?;
    let child = child_off.ok_or_else(|| anyhow!("child_pid offset not found in tracefs format"))?;
    Ok((parent, child))
}

fn extract_tracefs_offset(line: &str) -> Option<usize> {
    let after = line.split("offset:").nth(1)?;
    let num = after.split(';').next()?.trim();
    num.parse::<usize>().ok()
}

fn spawn_ringbuf_consumer<F>(
    ring_buf: RingBuf<aya::maps::MapData>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    delay_ms: u64,
    received: Arc<AtomicU64>,
    decode_errors: Arc<AtomicU64>,
    quiet_events: bool,
    on_record: F,
) -> tokio::task::JoinHandle<anyhow::Result<()>>
where
    F: Fn(&[u8], bool) -> bool + Send + 'static,
{
    tokio::spawn(async move {
        if delay_ms > 0 {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                _ = shutdown_rx.changed() => {}
            }
        }

        // SAFETY: `ring_buf` owns its BPF map file descriptor, which remains
        // open and unchanged for the entire lifetime of `async_fd`.
        let mut async_fd = unsafe { AsyncFd::register_with_interest(ring_buf, Interest::READABLE) }
            .context("failed to register ring buffer with tokio AsyncFd")?;

        drain_ring_buf(
            async_fd.get_mut(),
            &received,
            &decode_errors,
            quiet_events,
            &on_record,
        );

        loop {
            tokio::select! {
                readable = async_fd.readable_mut() => {
                    let mut guard = readable.context("ring buffer AsyncFd wait failed")?;
                    drain_ring_buf(
                        guard.get_inner_mut(),
                        &received,
                        &decode_errors,
                        quiet_events,
                        &on_record,
                    );
                    guard.clear_ready();
                }
                _ = shutdown_rx.changed() => {
                    drain_ring_buf(
                        async_fd.get_mut(),
                        &received,
                        &decode_errors,
                        quiet_events,
                        &on_record,
                    );
                    break;
                }
            }
        }
        Ok(())
    })
}

fn drain_ring_buf<T, F>(
    ring_buf: &mut RingBuf<T>,
    received: &AtomicU64,
    decode_errors: &AtomicU64,
    quiet_events: bool,
    on_record: &F,
) where
    T: std::borrow::BorrowMut<aya::maps::MapData>,
    F: Fn(&[u8], bool) -> bool,
{
    while let Some(item) = ring_buf.next() {
        if on_record(&item, quiet_events) {
            received.fetch_add(1, Ordering::Relaxed);
        } else {
            decode_errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn format_destination(event: &ConnectionEvent) -> String {
    let port = event.dst_port();
    match event.dst_ip_addr() {
        Some(IpAddr::V4(ip)) => format!("{ip}:{port}"),
        Some(IpAddr::V6(ip)) => format!("[{ip}]:{port}"),
        None => format!("<unknown-family-{}>:{port}", event.family),
    }
}

fn log_metrics<T: std::borrow::Borrow<aya::maps::MapData>>(
    label: &str,
    counters: &PerCpuArray<T, u64>,
    process_received: &AtomicU64,
    process_decode_errors: &AtomicU64,
    connect_received: &AtomicU64,
    connect_decode_errors: &AtomicU64,
    cgroup_enabled: bool,
) -> anyhow::Result<()> {
    let forks = sum_per_cpu(
        &counters
            .get(&COUNTER_FORK_TOTAL, 0)
            .context("failed to read COUNTER_FORK_TOTAL")?,
    );
    let execs = sum_per_cpu(
        &counters
            .get(&COUNTER_EXEC_TOTAL, 0)
            .context("failed to read COUNTER_EXEC_TOTAL")?,
    );
    let exits = sum_per_cpu(
        &counters
            .get(&COUNTER_EXIT_TOTAL, 0)
            .context("failed to read COUNTER_EXIT_TOTAL")?,
    );
    let proc_dropped = sum_per_cpu(
        &counters
            .get(&COUNTER_EVENTS_DROPPED, 0)
            .context("failed to read COUNTER_EVENTS_DROPPED")?,
    );
    let proc_rx = process_received.load(Ordering::Relaxed);
    let proc_bad = process_decode_errors.load(Ordering::Relaxed);

    if cgroup_enabled {
        let connect4 = sum_per_cpu(
            &counters
                .get(&COUNTER_CONNECT4_TOTAL, 0)
                .context("failed to read COUNTER_CONNECT4_TOTAL")?,
        );
        let connect6 = sum_per_cpu(
            &counters
                .get(&COUNTER_CONNECT6_TOTAL, 0)
                .context("failed to read COUNTER_CONNECT6_TOTAL")?,
        );
        let connect_dropped = sum_per_cpu(
            &counters
                .get(&COUNTER_CONNECT_EVENTS_DROPPED, 0)
                .context("failed to read COUNTER_CONNECT_EVENTS_DROPPED")?,
        );
        let connect_rx = connect_received.load(Ordering::Relaxed);
        let connect_bad = connect_decode_errors.load(Ordering::Relaxed);

        info!(
            "[metrics {label}] proc(forks={forks} execs={execs} exits={exits} rx={proc_rx} dropped={proc_dropped} bad={proc_bad}) \
             connect(v4={connect4} v6={connect6} rx={connect_rx} dropped={connect_dropped} bad={connect_bad})"
        );
    } else {
        info!(
            "[metrics {label}] proc(forks={forks} execs={execs} exits={exits} rx={proc_rx} dropped={proc_dropped} bad={proc_bad})"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_common::{AF_INET, AF_INET6, IPPROTO_TCP, IPPROTO_UDP};

    #[test]
    fn format_destination_formats_v4_and_v6() {
        let mut v4 = ConnectionEvent::zeroed();
        v4.family = AF_INET;
        v4.protocol = IPPROTO_TCP;
        v4.dst_ip[0] = u32::from_ne_bytes([127, 0, 0, 1]);
        v4.dst_port_be = 8080u16.to_be();
        assert_eq!(format_destination(&v4), "127.0.0.1:8080");

        let mut v6 = ConnectionEvent::zeroed();
        v6.family = AF_INET6;
        v6.protocol = IPPROTO_UDP;
        v6.dst_ip[3] = u32::from_ne_bytes([0, 0, 0, 1]);
        v6.dst_port_be = 5353u16.to_be();
        assert_eq!(format_destination(&v6), "[::1]:5353");
    }

    #[test]
    fn parse_sched_fork_offsets_matches_linux_6_17_format() {
        let sample = "\
name: sched_process_fork
ID: 198
format:
\tfield:__data_loc char[] parent_comm;\toffset:8;\tsize:4;\tsigned:0;
\tfield:pid_t parent_pid;\toffset:12;\tsize:4;\tsigned:1;
\tfield:__data_loc char[] child_comm;\toffset:16;\tsize:4;\tsigned:0;
\tfield:pid_t child_pid;\toffset:20;\tsize:4;\tsigned:1;
";
        assert_eq!(parse_sched_fork_offsets(sample).unwrap(), (12, 20));
    }
}
