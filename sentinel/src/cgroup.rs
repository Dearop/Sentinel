use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, bail};
use log::{debug, warn};

/// Default parent cgroup v2 directory for Sentinel-managed workloads.
pub const DEFAULT_CGROUP_ROOT: &str = "/sys/fs/cgroup/sentinel";

/// Validates that a cgroup target path is not the host root cgroup unless explicitly allowed.
pub fn validate_cgroup_path(path: &Path, allow_root: bool) -> anyhow::Result<()> {
    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if canonical == Path::new("/sys/fs/cgroup") && !allow_root {
        bail!(
            "refusing to attach cgroup hooks to root cgroup '/sys/fs/cgroup'; \
             target an isolated cgroup (e.g. /sys/fs/cgroup/sentinel-test) or pass --allow-root-cgroup"
        );
    }
    Ok(())
}

/// Validates a workload name so it maps safely to a single child directory inside cgroup2fs.
pub fn validate_workload_name(name: &str) -> anyhow::Result<()> {
    if name.is_empty() || name.len() > 64 {
        bail!("workload name '{name}' must be 1..=64 characters");
    }
    if name == "." || name == ".." {
        bail!("workload name '{name}' is not allowed");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        bail!(
            "workload name '{name}' contains invalid characters (allowed: ASCII alphanumeric, '-', '_', '.')"
        );
    }
    Ok(())
}

/// Represents a single Sentinel-managed workload cgroup v2 directory.
#[derive(Debug, Clone)]
pub struct ManagedCgroup {
    pub name: String,
    pub path: PathBuf,
    /// Kernel cgroup v2 ID (cgroup2fs directory inode, matching `bpf_get_current_cgroup_id()`).
    pub cgroup_id: u64,
}

impl ManagedCgroup {
    /// Opens `<cgroup>/cgroup.procs` for writing (with `O_CLOEXEC` set by Rust std).
    pub fn open_procs_writer(&self) -> anyhow::Result<File> {
        let procs_path = self.path.join("cgroup.procs");
        OpenOptions::new()
            .write(true)
            .open(&procs_path)
            .with_context(|| format!("failed to open {}", procs_path.display()))
    }

    /// Best-effort kills all processes remaining in this cgroup via Linux 5.14+ `cgroup.kill`.
    pub fn kill_all(&self) {
        let kill_path = self.path.join("cgroup.kill");
        if kill_path.exists() {
            if let Err(err) = fs::write(&kill_path, b"1\n") {
                debug!("failed to write {}: {err}", kill_path.display());
            }
        }
    }
}

/// Creates and cleans up cgroup v2 directories under a dedicated Sentinel parent cgroup.
pub struct CgroupManager {
    root: PathBuf,
    created_root: bool,
    workloads: Vec<ManagedCgroup>,
}

impl CgroupManager {
    /// Ensures the managed parent cgroup exists and is backed by cgroup v2 (`cgroup.procs`).
    pub fn new(root: PathBuf, allow_root: bool) -> anyhow::Result<Self> {
        validate_cgroup_path(&root, allow_root)?;

        let existed = root.exists();
        if !existed {
            fs::create_dir_all(&root)
                .with_context(|| format!("failed to create managed cgroup root {}", root.display()))?;
        }

        let procs_marker = root.join("cgroup.procs");
        if !procs_marker.exists() {
            bail!(
                "{} does not appear to be a cgroup v2 directory (missing cgroup.procs)",
                root.display()
            );
        }

        Ok(Self {
            root,
            created_root: !existed,
            workloads: Vec::new(),
        })
    }

    pub fn root_path(&self) -> &Path {
        &self.root
    }

    /// Opens the managed parent cgroup directory for attaching `cgroup_sock_addr` BPF programs.
    ///
    /// Attaching BPF hooks to this parent cgroup automatically applies to all child
    /// workload cgroups while `bpf_get_current_cgroup_id()` returns each leaf workload's ID.
    pub fn open_root_dir(&self) -> anyhow::Result<File> {
        File::open(&self.root)
            .with_context(|| format!("failed to open cgroup root {}", self.root.display()))
    }

    /// Creates a dedicated child cgroup `<root>/<name>` and reads its kernel `cgroup_id`.
    pub fn create_workload_cgroup(&mut self, name: &str) -> anyhow::Result<ManagedCgroup> {
        validate_workload_name(name)?;
        if self.workloads.iter().any(|w| w.name == name) {
            bail!("duplicate workload name '{name}'");
        }

        let path = self.root.join(name);
        if path.exists() {
            // Remove stale empty cgroup directory from a previous interrupted run if possible.
            let _ = fs::remove_dir(&path);
        }
        fs::create_dir(&path)
            .with_context(|| format!("failed to create workload cgroup {}", path.display()))?;

        let meta = fs::metadata(&path)
            .with_context(|| format!("failed to stat workload cgroup {}", path.display()))?;
        let cgroup_id = meta.ino();

        let managed = ManagedCgroup {
            name: name.to_string(),
            path,
            cgroup_id,
        };
        self.workloads.push(managed.clone());
        Ok(managed)
    }

    /// Terminates any lingering tasks if `force_kill` is true and removes managed cgroup directories.
    pub fn cleanup(&mut self, force_kill: bool) {
        for workload in self.workloads.drain(..).rev() {
            if force_kill {
                workload.kill_all();
            }
            if let Err(err) = remove_cgroup_with_retry(&workload.path) {
                warn!(
                    "failed to remove workload cgroup {}: {err}",
                    workload.path.display()
                );
            }
        }

        if self.created_root {
            if let Err(err) = remove_cgroup_with_retry(&self.root) {
                debug!(
                    "managed cgroup root {} left in place: {err}",
                    self.root.display()
                );
            }
            self.created_root = false;
        }
    }
}

impl Drop for CgroupManager {
    fn drop(&mut self) {
        self.cleanup(false);
    }
}

fn remove_cgroup_with_retry(path: &Path) -> std::io::Result<()> {
    // Kernel task teardown in cgroup.procs can lag a few milliseconds after wait().
    let mut last_err = None;
    for attempt in 0..10 {
        match fs::remove_dir(path) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt < 9 {
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
    }
    Err(last_err.expect("at least one attempt ran"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_cgroup_path_blocks_root_by_default() {
        assert!(validate_cgroup_path(Path::new("/sys/fs/cgroup"), false).is_err());
        assert!(validate_cgroup_path(Path::new("/sys/fs/cgroup"), true).is_ok());
        assert!(validate_cgroup_path(Path::new("/sys/fs/cgroup/sentinel"), false).is_ok());
    }

    #[test]
    fn validate_workload_name_rejects_unsafe_names() {
        assert!(validate_workload_name("web-1").is_ok());
        assert!(validate_workload_name("worker_02.prod").is_ok());
        assert!(validate_workload_name("").is_err());
        assert!(validate_workload_name(".").is_err());
        assert!(validate_workload_name("..").is_err());
        assert!(validate_workload_name("../escape").is_err());
        assert!(validate_workload_name("a/b").is_err());
        assert!(validate_workload_name("bad name").is_err());
    }
}
