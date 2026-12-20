use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;

use anyhow::{Context as _, bail};
use sentinel_common::{
    ConnectionEvent, PROCESS_EVENT_EXEC, PROCESS_EVENT_EXIT, PROCESS_EVENT_FORK, ProcessEvent,
};
use tokio::process::{Child, Command};

use crate::cgroup::{ManagedCgroup, validate_workload_name};

/// Parsed `--workload NAME=COMMAND` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadSpec {
    pub name: String,
    pub command: String,
}

impl WorkloadSpec {
    /// Parses `<name>=<shell-command>`.
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        let Some((name, command)) = raw.split_once('=') else {
            bail!("invalid --workload '{raw}': expected NAME=COMMAND");
        };
        let name = name.trim();
        let command = command.trim();
        validate_workload_name(name)?;
        if command.is_empty() {
            bail!("invalid --workload '{raw}': command cannot be empty");
        }
        Ok(Self {
            name: name.to_string(),
            command: command.to_string(),
        })
    }
}

/// Spawns `spec.command` via `/bin/sh -c` directly inside `cgroup` without a race window.
///
/// Opens `<cgroup>/cgroup.procs` before `fork()` and writes `"0\n"` inside `pre_exec`
/// using async-signal-safe `libc::write` so the process is already inside its dedicated
/// cgroup before `execve()` runs (and all child processes inherit that cgroup automatically).
pub fn spawn_in_cgroup(spec: &WorkloadSpec, cgroup: &ManagedCgroup) -> anyhow::Result<Child> {
    let procs_file = cgroup.open_procs_writer()?;
    let procs_fd = procs_file.as_raw_fd();

    let mut std_cmd = std::process::Command::new("/bin/sh");
    std_cmd.arg("-c").arg(&spec.command);

    // SAFETY: `pre_exec` runs between `fork()` and `execve()`. The closure calls
    // only async-signal-safe `libc::write` on `procs_fd` (which stays open in the
    // parent until `spawn()` returns and is automatically closed on `execve()` via O_CLOEXEC).
    unsafe {
        std_cmd.pre_exec(move || {
            let buf = b"0\n";
            let written = libc::write(procs_fd, buf.as_ptr().cast::<libc::c_void>(), buf.len());
            if written != buf.len() as isize {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut tokio_cmd = Command::from(std_cmd);
    let child = tokio_cmd.spawn().with_context(|| {
        format!(
            "failed to spawn workload '{}' inside {}",
            spec.name,
            cgroup.path.display()
        )
    })?;

    drop(procs_file);
    Ok(child)
}

/// Per-workload runtime telemetry and process-tree state.
#[derive(Debug, Clone)]
pub struct WorkloadState {
    pub name: String,
    pub cgroup_path: PathBuf,
    pub cgroup_id: u64,
    /// Kernel-namespace root PID (first process observed exec'ing in this workload's cgroup).
    pub root_pid: Option<u32>,
    /// Userspace-namespace PID returned by `Child::id()` (may differ inside a PID namespace).
    pub spawned_pid: Option<u32>,
    pub observed_pids: BTreeSet<u32>,
    pub active_pids: BTreeSet<u32>,
    pub parent_by_pid: BTreeMap<u32, u32>,
    pub forks: u64,
    pub execs: u64,
    pub exits: u64,
    pub connections: u64,
}

impl WorkloadState {
    fn new(cgroup: &ManagedCgroup) -> Self {
        Self {
            name: cgroup.name.clone(),
            cgroup_path: cgroup.path.clone(),
            cgroup_id: cgroup.cgroup_id,
            root_pid: None,
            spawned_pid: None,
            observed_pids: BTreeSet::new(),
            active_pids: BTreeSet::new(),
            parent_by_pid: BTreeMap::new(),
            forks: 0,
            execs: 0,
            exits: 0,
            connections: 0,
        }
    }

    /// Number of tracked descendant/child PIDs distinct from `root_pid`.
    pub fn child_pid_count(&self) -> usize {
        self.observed_pids
            .iter()
            .filter(|&&pid| Some(pid) != self.root_pid)
            .count()
    }
}

/// Tracks multiple simultaneous workloads indexed by kernel `cgroup_id`.
#[derive(Debug, Default)]
pub struct WorkloadTracker {
    by_cgroup_id: HashMap<u64, WorkloadState>,
    order: Vec<u64>,
}

impl WorkloadTracker {
    pub fn register(&mut self, cgroup: &ManagedCgroup) {
        self.order.push(cgroup.cgroup_id);
        self.by_cgroup_id
            .insert(cgroup.cgroup_id, WorkloadState::new(cgroup));
    }

    pub fn set_spawned_pid(&mut self, cgroup_id: u64, spawned_pid: u32) {
        if let Some(state) = self.by_cgroup_id.get_mut(&cgroup_id) {
            state.spawned_pid = Some(spawned_pid);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.by_cgroup_id.is_empty()
    }

    /// Associates a kernel `ProcessEvent` with a registered workload (if any).
    pub fn record_process_event(&mut self, event: &ProcessEvent) -> Option<&str> {
        let state = self.by_cgroup_id.get_mut(&event.cgroup_id)?;
        if state.root_pid.is_none() && event.kind == PROCESS_EVENT_EXEC {
            state.root_pid = Some(event.pid);
        }
        state.observed_pids.insert(event.pid);
        if event.ppid != 0 {
            state.parent_by_pid.insert(event.pid, event.ppid);
        }
        match event.kind {
            PROCESS_EVENT_FORK => {
                state.forks += 1;
                state.active_pids.insert(event.pid);
            }
            PROCESS_EVENT_EXEC => {
                state.execs += 1;
                state.active_pids.insert(event.pid);
            }
            PROCESS_EVENT_EXIT => {
                state.exits += 1;
                state.active_pids.remove(&event.pid);
            }
            _ => {}
        }
        Some(state.name.as_str())
    }

    /// Associates a kernel `ConnectionEvent` with a registered workload (if any).
    pub fn record_connection_event(&mut self, event: &ConnectionEvent) -> Option<&str> {
        let state = self.by_cgroup_id.get_mut(&event.cgroup_id)?;
        state.connections += 1;
        state.observed_pids.insert(event.pid);
        if event.ppid != 0 {
            state.parent_by_pid.insert(event.pid, event.ppid);
        }
        Some(state.name.as_str())
    }

    pub fn summaries(&self) -> Vec<String> {
        self.order
            .iter()
            .filter_map(|id| self.by_cgroup_id.get(id))
            .map(|w| {
                format!(
                    "workload={} cgroup={} cgroup_id={} root_pid={:?} total_pids={} child_pids={} active_pids={} forks={} execs={} exits={} connections={}",
                    w.name,
                    w.cgroup_path.display(),
                    w.cgroup_id,
                    w.root_pid,
                    w.observed_pids.len(),
                    w.child_pid_count(),
                    w.active_pids.len(),
                    w.forks,
                    w.execs,
                    w.exits,
                    w.connections,
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_cgroup(name: &str, cgroup_id: u64) -> ManagedCgroup {
        ManagedCgroup {
            name: name.to_string(),
            path: PathBuf::from(format!("/sys/fs/cgroup/sentinel/{name}")),
            cgroup_id,
        }
    }

    #[test]
    fn workload_spec_parses_valid_and_rejects_invalid() {
        let spec = WorkloadSpec::parse("web=python3 -m http.server 8080").unwrap();
        assert_eq!(spec.name, "web");
        assert_eq!(spec.command, "python3 -m http.server 8080");

        // Commands containing '=' must keep everything after the first '='.
        let spec_eq = WorkloadSpec::parse("api=FOO=1 /bin/true").unwrap();
        assert_eq!(spec_eq.name, "api");
        assert_eq!(spec_eq.command, "FOO=1 /bin/true");

        assert!(WorkloadSpec::parse("missing_equals").is_err());
        assert!(WorkloadSpec::parse("=cmd").is_err());
        assert!(WorkloadSpec::parse("web=   ").is_err());
        assert!(WorkloadSpec::parse("../bad=true").is_err());
    }

    #[test]
    fn tracker_isolates_multiple_workloads_and_tracks_children() {
        let mut tracker = WorkloadTracker::default();
        let web = fake_cgroup("web", 1001);
        let worker = fake_cgroup("worker", 1002);
        tracker.register(&web);
        tracker.register(&worker);
        tracker.set_spawned_pid(1001, 50);
        tracker.set_spawned_pid(1002, 60);

        // Root execs in web (kernel PID 500) and worker (kernel PID 600).
        let mut web_root = ProcessEvent::zeroed();
        web_root.cgroup_id = 1001;
        web_root.pid = 500;
        web_root.kind = PROCESS_EVENT_EXEC;
        assert_eq!(tracker.record_process_event(&web_root), Some("web"));

        let mut worker_root = ProcessEvent::zeroed();
        worker_root.cgroup_id = 1002;
        worker_root.pid = 600;
        worker_root.kind = PROCESS_EVENT_EXEC;
        assert_eq!(tracker.record_process_event(&worker_root), Some("worker"));

        // Web forks child 501, which execs and connects, then exits.
        let mut fork_ev = ProcessEvent::zeroed();
        fork_ev.cgroup_id = 1001;
        fork_ev.pid = 501;
        fork_ev.ppid = 500;
        fork_ev.kind = PROCESS_EVENT_FORK;
        assert_eq!(tracker.record_process_event(&fork_ev), Some("web"));

        let mut exec_ev = ProcessEvent::zeroed();
        exec_ev.cgroup_id = 1001;
        exec_ev.pid = 501;
        exec_ev.ppid = 500;
        exec_ev.kind = PROCESS_EVENT_EXEC;
        assert_eq!(tracker.record_process_event(&exec_ev), Some("web"));

        let mut conn_ev = ConnectionEvent::zeroed();
        conn_ev.cgroup_id = 1001;
        conn_ev.pid = 501;
        conn_ev.ppid = 500;
        assert_eq!(tracker.record_connection_event(&conn_ev), Some("web"));

        let mut exit_ev = ProcessEvent::zeroed();
        exit_ev.cgroup_id = 1001;
        exit_ev.pid = 501;
        exit_ev.ppid = 500;
        exit_ev.kind = PROCESS_EVENT_EXIT;
        assert_eq!(tracker.record_process_event(&exit_ev), Some("web"));

        // Unmanaged cgroup event is ignored.
        let mut host_ev = ProcessEvent::zeroed();
        host_ev.cgroup_id = 9999;
        host_ev.pid = 42;
        host_ev.kind = PROCESS_EVENT_EXEC;
        assert_eq!(tracker.record_process_event(&host_ev), None);

        // Worker connects directly from root PID 600.
        let mut w_conn = ConnectionEvent::zeroed();
        w_conn.cgroup_id = 1002;
        w_conn.pid = 600;
        assert_eq!(tracker.record_connection_event(&w_conn), Some("worker"));

        let web_state = &tracker.by_cgroup_id[&1001];
        assert_eq!(web_state.root_pid, Some(500));
        assert_eq!(web_state.child_pid_count(), 1);
        assert_eq!(web_state.forks, 1);
        assert_eq!(web_state.execs, 2);
        assert_eq!(web_state.exits, 1);
        assert_eq!(web_state.connections, 1);
        assert!(!web_state.active_pids.contains(&501));
        assert!(web_state.active_pids.contains(&500));
        assert_eq!(web_state.parent_by_pid.get(&501), Some(&500));

        let worker_state = &tracker.by_cgroup_id[&1002];
        assert_eq!(worker_state.root_pid, Some(600));
        assert_eq!(worker_state.child_pid_count(), 0);
        assert_eq!(worker_state.connections, 1);
    }
}
